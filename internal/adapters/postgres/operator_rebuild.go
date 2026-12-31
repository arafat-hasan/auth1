package postgres

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// rebuildBatch is how many rows a step of Rebuild reads and rewrites.
const rebuildBatch = 500

// indexedTables are the tables that hold a blind index or, for idempotency_keys, a key made of one
// (TDD-01 §3.2). TestEveryBlindIndexCovered (internal/ops) fails when another table gets one.
const indexedTables = "identifiers, challenges, challenge_sends, idempotency_keys"

// OperatorIndexes implements app.OperatorIndexes.
type OperatorIndexes struct {
	db   *bun.DB
	fc   app.FieldCrypto
	bidx app.BlindIndex
}

// NewOperatorIndexes returns the store on db, which opens the values with fc and indexes them
// with bidx, the new key's.
func NewOperatorIndexes(db *bun.DB, fc app.FieldCrypto, bidx app.BlindIndex) *OperatorIndexes {
	return &OperatorIndexes{db: db, fc: fc, bidx: bidx}
}

// exclude refuses while the service is running and locks the tables. A replica that is stopped has no connection; one that
// starts after the check waits for the locks at its first write.
func (r *OperatorIndexes) exclude(ctx context.Context, tx bun.Tx) error {
	var others int
	if err := tx.QueryRowContext(ctx, `
		SELECT count(*) FROM pg_stat_activity
		WHERE usename = current_user AND datname = current_database() AND pid <> pg_backend_pid()
			AND backend_type = 'client backend'`).Scan(&others); err != nil {
		return fmt.Errorf("look for the service: %w", err)
	}
	if others > 0 {
		return fmt.Errorf("%w", app.ErrServiceRunning)
	}
	if err := setLockTimeout(ctx, tx, operatorLockTimeout); err != nil {
		return fmt.Errorf("%w", err)
	}
	if _, err := tx.ExecContext(ctx, "LOCK TABLE "+indexedTables+" IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return fmt.Errorf("lock the tables: %w", err)
	}
	return nil
}

// Rebuild implements app.OperatorIndexes. The challenges to an identifier copy its index, and the
// sends their challenge's, so each value is opened once.
func (r *OperatorIndexes) Rebuild(ctx context.Context) (app.RebuiltIndexes, error) {
	const op = "rebuild indexes"
	var (
		n   app.RebuiltIndexes
		err error
	)
	t := txFrom(ctx)
	if t == nil {
		return n, fmt.Errorf("%s: %w", op, ErrNoTransaction)
	}
	if err := r.exclude(ctx, t.tx); err != nil {
		return n, fmt.Errorf("%s: %w", op, err)
	}
	var bad unreadable
	if n.Identifiers, err = r.identifiers(ctx, t.tx, &bad); err != nil {
		return n, fmt.Errorf("%s: %w", op, err)
	}
	copied, err := affected(t.tx.ExecContext(ctx, `
		UPDATE challenges c SET target_bidx = i.value_bidx FROM identifiers i
		WHERE i.id = c.identifier_id AND c.target_bidx <> i.value_bidx`))
	if err != nil {
		return n, fmt.Errorf("%s: challenges of identifiers: %w", op, err)
	}
	own, err := r.targets(ctx, t.tx, &bad)
	if err != nil {
		return n, fmt.Errorf("%s: %w", op, err)
	}
	if bad.count > 0 {
		return n, fmt.Errorf("%s: %w", op, bad.err())
	}
	n.Challenges = copied + own
	if n.Sends, err = affected(t.tx.ExecContext(ctx, `
		UPDATE challenge_sends s SET target_bidx = c.target_bidx FROM challenges c
		WHERE c.id = s.challenge_id AND s.target_bidx <> c.target_bidx`)); err != nil {
		return n, fmt.Errorf("%s: sends: %w", op, err)
	}
	// A key of the bootstrap job under the old index would never be found again. Without it, the job
	// finds what it has invited by the identifier (TDD-02 §8.1). A key under the new index stays.
	if n.BootstrapKeys, err = affected(t.tx.ExecContext(ctx, `
		DELETE FROM idempotency_keys k WHERE k.caller = ? AND starts_with(k.key, ?)
			AND NOT EXISTS (SELECT 1 FROM identifiers i WHERE k.key = ? || encode(i.value_bidx, 'hex'))`,
		app.BootstrapCaller, app.BootstrapJob+":", app.BootstrapJob+":")); err != nil {
		return n, fmt.Errorf("%s: bootstrap keys: %w", op, err)
	}
	return n, nil
}

// indexedValue is a row with an encrypted value and its index.
type indexedValue struct {
	id    uuid.UUID
	kind  string // the identifier's type, or the challenge's purpose
	value []byte
	bidx  []byte
	live  bool // verified and current, so its index is unique (I-1)
}

// identifiers rebuilds identifiers.value_bidx.
func (r *OperatorIndexes) identifiers(ctx context.Context, tx bun.Tx, bad *unreadable) (int, error) {
	total := 0
	for after := uuid.Nil; ; {
		page, err := readIndexed(ctx, tx, `SELECT id, type, value, value_bidx, verified_at IS NOT NULL AND retired_at IS NULL
			FROM identifiers WHERE id > ? ORDER BY id LIMIT ?`, after, rebuildBatch)
		if err != nil {
			return total, fmt.Errorf("identifiers: %w", err)
		}
		if len(page) == 0 {
			return total, nil
		}
		after = page[len(page)-1].id
		stale, err := r.recompute(page, bad, tableIdentifiers, "value", func(v indexedValue) (string, error) { return v.kind, nil })
		if err != nil {
			return total, err
		}
		if err := conflicts(ctx, tx, page, stale); err != nil {
			return total, err
		}
		n, err := storeIndexes(ctx, tx, tableIdentifiers, "value_bidx", stale)
		if err != nil {
			return total, fmt.Errorf("identifiers: %w", err)
		}
		total += n
	}
}

// targets rebuilds challenges.target_bidx for the challenges to a value under change, which has no
// identifier yet: its type is the one the purpose changes (TDD-02 §7).
func (r *OperatorIndexes) targets(ctx context.Context, tx bun.Tx, bad *unreadable) (int, error) {
	total := 0
	for after := uuid.Nil; ; {
		page, err := readIndexed(ctx, tx, `SELECT id, purpose, target_value, target_bidx, false
			FROM challenges WHERE id > ? AND identifier_id IS NULL ORDER BY id LIMIT ?`, after, rebuildBatch)
		if err != nil {
			return total, fmt.Errorf("challenges: %w", err)
		}
		if len(page) == 0 {
			return total, nil
		}
		after = page[len(page)-1].id
		stale, err := r.recompute(page, bad, tableChallenges, "target_value", func(v indexedValue) (string, error) {
			switch flow.Purpose(v.kind) {
			case flow.PurposeEmailChangeNew:
				return "email", nil
			case flow.PurposePhoneChange:
				return "phone", nil
			default:
				return "", fmt.Errorf("no identifier type is known for purpose %s", v.kind)
			}
		})
		if err != nil {
			return total, err
		}
		n, err := storeIndexes(ctx, tx, tableChallenges, "target_bidx", stale)
		if err != nil {
			return total, fmt.Errorf("challenges: %w", err)
		}
		total += n
	}
}

// readIndexed reads the rows of query.
func readIndexed(ctx context.Context, tx bun.Tx, query string, args ...any) ([]indexedValue, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []indexedValue
	for rows.Next() {
		var v indexedValue
		if err := rows.Scan(&v.id, &v.kind, &v.value, &v.bidx, &v.live); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// maxUnreadableNamed bounds the rows an app.ErrIndexUnreadable names.
const maxUnreadableNamed = 100

// unreadable collects the rows whose value cannot be opened, so that one run finds them all.
type unreadable struct {
	count int
	rows  []string
}

func (u *unreadable) add(row string) {
	if u.count++; len(u.rows) < maxUnreadableNamed {
		u.rows = append(u.rows, row)
	}
}

func (u *unreadable) err() error {
	more := ""
	if n := u.count - len(u.rows); n > 0 {
		more = fmt.Sprintf(" and %d more", n)
	}
	return fmt.Errorf("%w: %s%s", app.ErrIndexUnreadable, strings.Join(u.rows, ", "), more)
}

// recompute sets the page's indexes under the new key and returns the rows whose index differs. It
// adds those it cannot open to bad. An error names the row, never its value.
func (r *OperatorIndexes) recompute(page []indexedValue, bad *unreadable, table, column string, idType func(indexedValue) (string, error)) ([]indexedValue, error) {
	var stale []indexedValue
	for i, v := range page {
		fail := func(err error) error { return fmt.Errorf("%s.%s %s: %w", table, column, v.id, err) }
		kind, err := idType(v)
		if err != nil {
			return nil, fail(err)
		}
		plain, err := r.fc.Open(app.NewPlace(table, column, v.id), v.value)
		if errors.Is(err, app.ErrCiphertextInvalid) || errors.Is(err, app.ErrUnknownKey) {
			bad.add(fmt.Sprintf("%s.%s %s", table, column, v.id))
			continue
		}
		if err != nil {
			return nil, fail(err)
		}
		bidx, err := r.bidx.Compute(kind, plain)
		clear(plain)
		if err != nil {
			return nil, fail(err)
		}
		if !bytes.Equal(bidx, v.bidx) {
			page[i].bidx = bidx
			stale = append(stale, page[i])
		}
	}
	return stale, nil
}

// conflicts returns app.ErrIndexConflict, naming both identifiers, when a verified, current one of
// page has the new index of another: in the page, or in the table, where an index under the new key
// is one this run stored, or a replica that ran under it before.
func conflicts(ctx context.Context, tx bun.Tx, page, stale []indexedValue) error {
	conflict := func(a, b uuid.UUID) error {
		return fmt.Errorf("%w: identifiers %s and %s", app.ErrIndexConflict, a, b)
	}
	seen := make(map[string]uuid.UUID, len(page))
	for _, v := range page {
		if !v.live {
			continue
		}
		key := v.kind + "\x00" + string(v.bidx)
		if other, ok := seen[key]; ok {
			return conflict(other, v.id)
		}
		seen[key] = v.id
	}
	var params []any
	for _, v := range stale {
		if v.live {
			params = append(params, v.id, v.kind, v.bidx)
		}
	}
	if len(params) == 0 {
		return nil
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT fresh.id, i.id FROM (VALUES `+valueRows("(?::uuid, ?::text, ?::bytea)", len(params)/3)+`) AS fresh (id, type, bidx)
		JOIN identifiers i ON i.type = fresh.type AND i.value_bidx = fresh.bidx AND i.id <> fresh.id
		WHERE i.verified_at IS NOT NULL AND i.retired_at IS NULL LIMIT 1`, params...)
	if err != nil {
		return fmt.Errorf("identifiers: look for conflicts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		var a, b uuid.UUID
		if err := rows.Scan(&a, &b); err != nil {
			return fmt.Errorf("identifiers: look for conflicts: %w", err)
		}
		return conflict(b, a)
	}
	return rows.Err()
}

// storeIndexes writes the stale rows' new indexes and returns how many.
func storeIndexes(ctx context.Context, tx bun.Tx, table, column string, stale []indexedValue) (int, error) {
	if len(stale) == 0 {
		return 0, nil
	}
	params := make([]any, 0, 2*len(stale))
	for _, v := range stale {
		params = append(params, v.id, v.bidx)
	}
	return affected(tx.ExecContext(ctx, "UPDATE "+table+" t SET "+column+" = fresh.bidx FROM (VALUES "+
		valueRows("(?::uuid, ?::bytea)", len(stale))+") AS fresh (id, bidx) WHERE t.id = fresh.id", params...))
}

// affected is how many rows a statement changed.
func affected(res sql.Result, err error) (int, error) {
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// valueRows is n times row, for VALUES.
func valueRows(row string, n int) string {
	return strings.TrimSuffix(strings.Repeat(row+", ", n), ", ")
}

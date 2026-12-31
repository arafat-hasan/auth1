package postgres

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/arafat-hasan/auth1/internal/app"
)

// keyColumn is a column of a primary key and how a statement reads and passes it as text.
type keyColumn struct {
	name string
	read string // the expression that gives it as text
	arg  string // the placeholder that takes that text
}

func uuidKey(name string) keyColumn { return keyColumn{name, name + "::text", "?::uuid"} }

// sealedColumn is an encrypted column (TDD-01 §3.1): where it is, its table's primary key and the
// place of its value in the row with that key.
type sealedColumn struct {
	table, column string
	key           []keyColumn
	place         func(c sealedColumn, key []string) (app.Place, error)
}

func (c sealedColumn) name() string { return c.table + "." + c.column }

// placeByID is the place in a table whose primary key is one uuid.
func placeByID(c sealedColumn, key []string) (app.Place, error) {
	id, err := uuid.Parse(key[0])
	if err != nil {
		return app.Place{}, err
	}
	return app.NewPlace(c.table, c.column, id), nil
}

// sealedColumns are the encrypted columns. TestEveryEncryptedColumnCovered (internal/ops) fails
// when the schema has a bytea column that is neither here nor known to hold no ciphertext.
var sealedColumns = []sealedColumn{
	{tableAccounts, "display_name", []keyColumn{uuidKey("id")}, placeByID},
	{tableIdentifiers, "value", []keyColumn{uuidKey("id")}, placeByID},
	{tableTOTP, "secret", []keyColumn{uuidKey("account_id")}, placeByID},
	{tableFlows, "pending_secret", []keyColumn{uuidKey("id")}, placeByID},
	{tableChallenges, "secret", []keyColumn{uuidKey("id")}, placeByID},
	{tableChallenges, "target_value", []keyColumn{uuidKey("id")}, placeByID},
	{tableRefreshTokens, "successor_enc", []keyColumn{{"token_hash", "encode(token_hash, 'hex')", "decode(?, 'hex')"}},
		func(c sealedColumn, key []string) (app.Place, error) {
			hash, err := hex.DecodeString(key[0])
			if err != nil {
				return app.Place{}, err
			}
			return app.NewKeyPlace(c.table, c.column, hash), nil
		}},
	{"idempotency_keys", "response", []keyColumn{{"caller", "caller", "?::text"}, {"key", "key", "?::text"}},
		func(_ sealedColumn, key []string) (app.Place, error) {
			return place(app.IdempotencyRequest{Caller: key[0], Key: key[1]}), nil
		}},
}

// maxResealBytes bounds the ciphertext of one rewriting statement: an idempotency key's response
// may be 64 KiB, everything else is short.
const maxResealBytes = 1 << 20

// OperatorFields implements app.OperatorFields.
type OperatorFields struct {
	db *bun.DB
	fc app.FieldResealer
}

// NewOperatorFields returns the store on db, which seals with fc.
func NewOperatorFields(db *bun.DB, fc app.FieldResealer) *OperatorFields {
	return &OperatorFields{db: db, fc: fc}
}

// ActiveKey implements app.OperatorFields.
func (r *OperatorFields) ActiveKey() uint16 {
	id, _ := r.fc.ActiveKey()
	return id
}

// Columns implements app.OperatorFields.
func (r *OperatorFields) Columns() []string {
	out := make([]string, len(sealedColumns))
	for i, c := range sealedColumns {
		out[i] = c.name()
	}
	return out
}

// staleValue is a value read under another key, and what replaces it.
type staleValue struct {
	key      []string
	old, new []byte
}

// Reseal implements app.OperatorFields. It reads without a lock and seals outside any transaction
// (G-4). A value is then replaced only if it is still the one that was read, by a statement that
// skips the rows somebody holds, so it neither waits for a request nor overwrites one.
func (r *OperatorFields) Reseal(ctx context.Context, column string, after []string, limit int) (app.ResealedPage, error) {
	i := slices.IndexFunc(sealedColumns, func(c sealedColumn) bool { return c.name() == column })
	if i < 0 {
		return app.ResealedPage{}, fmt.Errorf("re-encrypt: no encrypted column %s", column)
	}
	if limit < 1 {
		return app.ResealedPage{}, fmt.Errorf("re-encrypt %s: a page of %d rows", column, limit)
	}
	c := sealedColumns[i]
	stale, page, err := r.stale(ctx, c, after, limit)
	if err != nil {
		return app.ResealedPage{}, fmt.Errorf("re-encrypt %s: %w", column, err)
	}
	var fresh []staleValue
	size := 0
	flush := func() error {
		if len(fresh) == 0 {
			return nil
		}
		n, err := r.replace(ctx, c, fresh)
		if err != nil {
			return fmt.Errorf("re-encrypt %s: %w", column, err)
		}
		page.Resealed += n
		page.Left += len(fresh) - n
		fresh, size = nil, 0
		return nil
	}
	for _, v := range stale {
		// What was replaced so far counts, whatever ends the page.
		at, err := c.place(c, v.key)
		if err != nil {
			return page, fmt.Errorf("re-encrypt %s: row: %w", column, err)
		}
		plain, err := r.fc.Open(at, v.old)
		if errors.Is(err, app.ErrCiphertextInvalid) || errors.Is(err, app.ErrUnknownKey) {
			page.Unreadable++
			// A token's hash and a caller's idempotency key are not for output (G-6).
			if len(v.key) == 1 && uuid.Validate(v.key[0]) == nil {
				page.UnreadableRows = append(page.UnreadableRows, column+" "+v.key[0])
			}
			continue
		}
		if err != nil {
			return page, fmt.Errorf("re-encrypt %s: open: %w", column, err)
		}
		v.new, err = r.fc.Seal(at, plain)
		clear(plain)
		if err != nil {
			return page, fmt.Errorf("re-encrypt %s: seal: %w", column, err)
		}
		fresh = append(fresh, v)
		if size += len(v.old) + len(v.new); size >= maxResealBytes {
			if err := flush(); err != nil {
				return page, err
			}
		}
	}
	err = flush() // which adds to page
	return page, err
}

// pageQuery is the read of up to limit rows of c past after (nil: from the start), in key order: each
// row's key as text and its value, or null for a value that starts with header. ORDER BY names the
// table: a bare id there is the output column id::text, whose order no index has.
func (c sealedColumn) pageQuery(header []byte, after []string, limit int) (string, []any) {
	names, reads, args := make([]string, len(c.key)), make([]string, len(c.key)), make([]string, len(c.key))
	for i, k := range c.key {
		names[i], reads[i], args[i] = c.table+"."+k.name, k.read, k.arg
	}
	q := fmt.Sprintf("SELECT %s, CASE WHEN substring(%s FROM 1 FOR %d) <> ? THEN %[2]s END FROM %[4]s WHERE %[2]s IS NOT NULL",
		strings.Join(reads, ", "), c.column, len(header), c.table)
	params := []any{header}
	if after != nil {
		q += fmt.Sprintf(" AND (%s) > (%s)", strings.Join(names, ", "), strings.Join(args, ", "))
		for _, a := range after {
			params = append(params, a)
		}
	}
	return q + " ORDER BY " + strings.Join(names, ", ") + " LIMIT ?", append(params, limit)
}

// stale reads the next page of c past after and returns its values that are not under the active
// key, and the page with its Next.
func (r *OperatorFields) stale(ctx context.Context, c sealedColumn, after []string, limit int) ([]staleValue, app.ResealedPage, error) {
	_, header := r.fc.ActiveKey()
	if len(header) == 0 {
		return nil, app.ResealedPage{}, errors.New("the active key marks no ciphertext") // every value would look done
	}
	q, params := c.pageQuery(header, after, limit)
	rows, err := Conn(ctx, r.db).QueryContext(ctx, q, params...)
	if err != nil {
		return nil, app.ResealedPage{}, fmt.Errorf("read: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var (
		out  []staleValue
		page app.ResealedPage
		n    int
	)
	for rows.Next() {
		v := staleValue{key: make([]string, len(c.key))}
		dest := make([]any, 0, len(c.key)+1)
		for i := range v.key {
			dest = append(dest, &v.key[i])
		}
		if err := rows.Scan(append(dest, &v.old)...); err != nil {
			return nil, app.ResealedPage{}, fmt.Errorf("read: %w", err)
		}
		if n++; n == limit {
			page.Next = v.key
		}
		if v.old != nil {
			out = append(out, v)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, app.ResealedPage{}, fmt.Errorf("read: %w", err)
	}
	return out, page, nil
}

// replace writes the fresh values whose old one is still in place, in one statement, and returns
// how many. Every condition is on the row as locked, so no change made since the read is lost.
func (r *OperatorFields) replace(ctx context.Context, c sealedColumn, fresh []staleValue) (int, error) {
	keys, args, same, chosen := make([]string, len(c.key)), make([]string, len(c.key)), make([]string, len(c.key)), make([]string, len(c.key))
	names := make([]string, len(c.key))
	for i, k := range c.key {
		names[i] = k.name
		keys[i], args[i] = fmt.Sprintf("k%d", i), k.arg
		same[i] = fmt.Sprintf("t.%s = fresh.k%d", k.name, i)
		chosen[i] = "t." + k.name
	}
	row := "(" + strings.Join(args, ", ") + ", ?::bytea, ?::bytea)"
	var params []any
	for _, v := range fresh {
		for _, k := range v.key {
			params = append(params, k)
		}
		params = append(params, v.old, v.new)
	}
	q := fmt.Sprintf(`
		WITH fresh (%[1]s, old, new) AS (VALUES %[2]s),
		due AS (
			SELECT %[3]s FROM %[4]s t JOIN fresh ON %[5]s
			WHERE t.%[6]s = fresh.old
			FOR NO KEY UPDATE OF t SKIP LOCKED
		)
		UPDATE %[4]s t SET %[6]s = fresh.new FROM fresh
		WHERE %[5]s AND t.%[6]s = fresh.old AND (%[3]s) IN (SELECT %[7]s FROM due)`,
		strings.Join(keys, ", "), valueRows(row, len(fresh)), strings.Join(chosen, ", "),
		c.table, strings.Join(same, " AND "), c.column, strings.Join(names, ", "))
	n, err := affected(Conn(ctx, r.db).ExecContext(ctx, q, params...))
	if err != nil {
		return 0, fmt.Errorf("replace: %w", err)
	}
	return n, nil
}

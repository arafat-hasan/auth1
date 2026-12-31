package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// operatorLockTimeout bounds each lock wait of an operator command: a stuck transaction fails the
// run, which is seen and run again, rather than block it for ever.
const operatorLockTimeout = "5s"

// lockAccounts locks the accounts of ids that exist, in id order (G-5), and records them so that
// Do sets their versions and Outbox.Event may write about them. It returns their statuses. Unlike
// Accounts.GetForUpdate it opens no encrypted value.
func lockAccounts(ctx context.Context, t *txn, ids []string) (map[uuid.UUID]string, error) {
	if len(t.sessions) > 0 || len(t.flows) > 0 || t.smsBudget {
		return nil, fmt.Errorf("lock accounts: %w", ErrLockOrder)
	}
	if err := setLockTimeout(ctx, t.tx, operatorLockTimeout); err != nil {
		return nil, err
	}
	rows, err := t.tx.QueryContext(ctx, "SELECT id, version, status FROM accounts WHERE id = ANY(?::uuid[]) ORDER BY id FOR UPDATE",
		pgdialect.Array(ids))
	if err != nil {
		return nil, fmt.Errorf("lock accounts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[uuid.UUID]string, len(ids))
	for rows.Next() {
		var (
			id      uuid.UUID
			version int64
			status  string
		)
		if err := rows.Scan(&id, &version, &status); err != nil {
			return nil, fmt.Errorf("lock accounts: %w", err)
		}
		t.lock(id, version)
		out[id] = status
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("lock accounts: %w", err)
	}
	return out, nil
}

// OperatorSessions implements app.OperatorSessions.
type OperatorSessions struct {
	db *bun.DB
}

// NewOperatorSessions returns the store on db.
func NewOperatorSessions(db *bun.DB) *OperatorSessions { return &OperatorSessions{db: db} }

// Now implements app.OperatorSessions.
func (r *OperatorSessions) Now(ctx context.Context) (time.Time, error) {
	var now time.Time
	if err := Conn(ctx, r.db).QueryRowContext(ctx, "SELECT now()").Scan(&now); err != nil {
		return time.Time{}, fmt.Errorf("read the database's time: %w", err)
	}
	return now, nil
}

// OpenSince implements app.OperatorSessions. now() in a transaction is when it began, which
// pg_stat_activity has as xact_start.
func (r *OperatorSessions) OpenSince(ctx context.Context, before time.Time) (bool, error) {
	var open bool
	if err := Conn(ctx, r.db).QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE usename = current_user AND datname = current_database() AND pid <> pg_backend_pid() AND xact_start <= ?)`,
		before).Scan(&open); err != nil {
		return false, fmt.Errorf("look for open transactions: %w", err)
	}
	return open, nil
}

// RevokeBatch implements app.OperatorSessions.
func (r *OperatorSessions) RevokeBatch(ctx context.Context, before time.Time, after uuid.UUID, limit int) ([]app.RevokedSessions, uuid.UUID, error) {
	const op = "revoke sessions"
	t := txFrom(ctx)
	if t == nil {
		return nil, uuid.Nil, fmt.Errorf("%s: %w", op, ErrNoTransaction)
	}
	var ids []string
	if err := t.tx.NewRaw("SELECT DISTINCT s.account_id FROM sessions s WHERE s.account_id > ? AND s.created_at <= ? AND "+
		sessionLive+" ORDER BY s.account_id LIMIT ?", after, before, limit).Scan(ctx, &ids); err != nil {
		return nil, uuid.Nil, fmt.Errorf("%s: find accounts: %w", op, err)
	}
	if len(ids) == 0 {
		return nil, uuid.Nil, nil
	}
	last, err := uuid.Parse(ids[len(ids)-1])
	if err != nil {
		return nil, uuid.Nil, fmt.Errorf("%s: %w", op, err)
	}
	if _, err := lockAccounts(ctx, t, ids); err != nil {
		return nil, uuid.Nil, fmt.Errorf("%s: %w", op, err)
	}
	rows, err := t.tx.QueryContext(ctx, `
		WITH revoked AS (
			UPDATE sessions s SET revoked_at = now(), revoke_reason = ?
			WHERE s.account_id = ANY(?::uuid[]) AND s.created_at <= ? AND `+sessionLive+`
			RETURNING s.account_id
		)
		SELECT account_id, count(*) FROM revoked GROUP BY account_id ORDER BY account_id`,
		session.RevokeOperator, pgdialect.Array(ids), before)
	if err != nil {
		return nil, uuid.Nil, fmt.Errorf("%s: %w", op, err)
	}
	defer func() { _ = rows.Close() }()
	var out []app.RevokedSessions
	for rows.Next() {
		var s app.RevokedSessions
		if err := rows.Scan(&s.AccountID, &s.Count); err != nil {
			return nil, uuid.Nil, fmt.Errorf("%s: %w", op, err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, uuid.Nil, fmt.Errorf("%s: %w", op, err)
	}
	return out, last, nil
}

// RevokeAccount implements app.OperatorSessions.
func (r *OperatorSessions) RevokeAccount(ctx context.Context, id uuid.UUID) (int, error) {
	const op = "revoke sessions"
	t := txFrom(ctx)
	if t == nil {
		return 0, fmt.Errorf("%s: %w", op, ErrNoTransaction)
	}
	locked, err := lockAccounts(ctx, t, []string{id.String()})
	if err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	if _, ok := locked[id]; !ok {
		return 0, fmt.Errorf("%s: %w", op, app.ErrAccountUnknown)
	}
	return (&Sessions{db: r.db}).RevokeAll(ctx, id, session.RevokeOperator)
}

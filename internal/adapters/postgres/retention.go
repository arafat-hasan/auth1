package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
)

// Retention deletes and clears the rows past the horizons of TDD-01 §5, for the purge and
// detail-clearing jobs, and creates the audit partitions. Each purge or clearing takes one batch: at most limit rows older than olderThan by
// the database's now(), oldest first, and returns how many; a batch shorter than limit is the
// last for now. Rows are taken FOR UPDATE SKIP LOCKED, so a batch never waits for a request
// that holds one, and leaves it for a later run.
type Retention struct {
	db *bun.DB
}

// NewRetention returns the store on db.
func NewRetention(db *bun.DB) *Retention { return &Retention{db: db} }

// due is the batch of a retention statement: the key of each row of table whose column is before
// the cut-off and that meets cond, oldest first, locked. Its arguments are the age in
// microseconds and the limit. key is ctid for a table without a single-column key: under the row
// lock it cannot move. Use it as ANY(ARRAY(due)): the array is evaluated once, so the limit
// holds, and the outer statement reads it through an index, where a join to a CTE may scan the
// table.
func due(table, key, column, cond string) string {
	return "SELECT " + key + " FROM " + table + " WHERE " + column + " < now() - ? * interval '1 microsecond'" +
		cond + " ORDER BY " + column + " LIMIT ? FOR UPDATE SKIP LOCKED"
}

// deleteDue deletes the due batch of a table whose rows nothing references.
func deleteDue(table, key, column string) string {
	return "DELETE FROM " + table + " WHERE " + key + " = ANY(ARRAY(" + due(table, key, column, "") + "))"
}

// The statements of the kinds without children. Each reads the index on its cut-off column.
var (
	purgeIdempotencyKeys  = deleteDue("idempotency_keys", "ctid", "created_at")
	purgeClientAssertions = deleteDue("client_assertions", "ctid", "expires_at")
	purgeOutbox           = deleteDue("outbox", "id", "published_at") // null, so never due, until published
	purgeThrottles        = deleteDue("sign_in_throttles", "ctid", "updated_at")
	purgeSMSBudget        = deleteDue("sms_budget", "hour", "hour")
)

// PurgeIdempotencyKeys deletes the idempotency keys created before the horizon. A key being
// claimed again is locked, and so skipped; once claimed it is no longer old (I-9).
func (r *Retention) PurgeIdempotencyKeys(ctx context.Context, olderThan time.Duration, limit int) (int, error) {
	return r.batch(ctx, "purge idempotency keys", purgeIdempotencyKeys, olderThan, limit)
}

// PurgeClientAssertions deletes the client assertions that expired before the horizon.
func (r *Retention) PurgeClientAssertions(ctx context.Context, olderThan time.Duration, limit int) (int, error) {
	return r.batch(ctx, "purge client assertions", purgeClientAssertions, olderThan, limit)
}

// PurgeOutbox deletes the outbox rows published before the horizon, skipped ones included. A
// pending or parked row is not published, so it is never deleted.
func (r *Retention) PurgeOutbox(ctx context.Context, olderThan time.Duration, limit int) (int, error) {
	return r.batch(ctx, "purge outbox", purgeOutbox, olderThan, limit)
}

// PurgeThrottles deletes the sign-in throttles not updated since the horizon.
func (r *Retention) PurgeThrottles(ctx context.Context, olderThan time.Duration, limit int) (int, error) {
	return r.batch(ctx, "purge sign-in throttles", purgeThrottles, olderThan, limit)
}

// PurgeSMSBudget deletes the SMS counters of the hours before the horizon.
func (r *Retention) PurgeSMSBudget(ctx context.Context, olderThan time.Duration, limit int) (int, error) {
	return r.batch(ctx, "purge sms budget", purgeSMSBudget, olderThan, limit)
}

// batch runs a one-statement batch and returns how many rows it took.
func (r *Retention) batch(ctx context.Context, op, query string, olderThan time.Duration, limit int) (int, error) {
	res, err := Conn(ctx, r.db).ExecContext(ctx, query, micros(olderThan), limit)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	return int(n), nil
}

// deleteDueWith is deleteDue for a table keyed by id, deleting first the rows of child, which
// reference it by fk. The parents are locked before a child is touched, so two overlapping purges
// cannot wait for each other in a circle.
func deleteDueWith(table, column, cond, child, fk string) string {
	return "WITH due AS MATERIALIZED (SELECT ARRAY(" + due(table, "id", column, cond) + ") AS ids), " +
		"children AS (DELETE FROM " + child + " WHERE " + fk + " = ANY((SELECT ids FROM due)::uuid[])) " +
		"DELETE FROM " + table + " WHERE id = ANY((SELECT ids FROM due)::uuid[])"
}

// pendingMark is the condition that the flow f marks its account a as one deleted while pending:
// the registration or invitation that the transaction deleting the account cancelled. Both times
// are that transaction's now(), and an account that was ever active had completed its flow instead
// (TDD-01 §5).
const pendingMark = "(f.kind IN ('registration', 'invitation') AND a.status = 'deleted' AND f.cancelled_at = a.status_changed_at)"

// flowClosedAt is when the flow f closed, and flowIsClosed that it did: the expression and the
// predicate of the index flows_closed.
const (
	flowClosedAt = "coalesce(f.completed_at, f.cancelled_at)"
	flowIsClosed = "(f.completed_at IS NOT NULL OR f.cancelled_at IS NOT NULL)"
)

// The statements of the kinds with children.
var (
	purgeChallenges = deleteDueWith("challenges", "closed_at",
		" AND (SELECT "+flowIsClosed+" FROM flows f WHERE f.id = flow_id)", "challenge_sends", "challenge_id")
	purgeRevokedSessions = deleteDueWith("sessions", "revoked_at", "", "refresh_tokens", "session_id")
	purgeExpiredSessions = deleteDueWith("sessions", "least(idle_expires_at, absolute_expires_at)", " AND revoked_at IS NULL",
		"refresh_tokens", "session_id")
)

// lockDueFlows locks the closed flows to purge. It leaves a pendingMark to the purge of its
// account, which finds the account by it.
const lockDueFlows = "SELECT f.id FROM flows f WHERE " + flowIsClosed + " AND " + flowClosedAt + ` < now() - ? * interval '1 microsecond'
	AND (f.kind NOT IN ('registration', 'invitation')
		OR (SELECT ` + pendingMark + ` IS NOT TRUE FROM accounts a WHERE a.id = f.account_id))
	ORDER BY ` + flowClosedAt + " LIMIT ? FOR UPDATE OF f SKIP LOCKED"

// purgeLockTimeout bounds the wait of PurgeFlows and PurgeExpiredAccounts for a child row, which they
// lock without skipping while they hold its parents: a stuck transaction fails the run, which is
// seen and tried again, rather than block it for ever.
const purgeLockTimeout = "5s"

// setLockTimeout bounds every lock wait in the rest of the transaction.
func setLockTimeout(ctx context.Context, tx bun.Tx, timeout string) error {
	if _, err := tx.ExecContext(ctx, "SET LOCAL lock_timeout = '"+timeout+"'"); err != nil {
		return fmt.Errorf("lock timeout: %w", err)
	}
	return nil
}

// PurgeChallenges deletes the challenges closed before the horizon, with their sends. It keeps
// those of an open flow, which still reads them: a resend needs the last one, expired or not
// (TDD-01 §5). A flow never reopens, so the unlocked read of it is safe.
func (r *Retention) PurgeChallenges(ctx context.Context, olderThan time.Duration, limit int) (int, error) {
	return r.batch(ctx, "purge challenges", purgeChallenges, olderThan, limit)
}

// PurgeRevokedSessions deletes the sessions revoked before the horizon, with their tokens.
func (r *Retention) PurgeRevokedSessions(ctx context.Context, olderThan time.Duration, limit int) (int, error) {
	return r.batch(ctx, "purge revoked sessions", purgeRevokedSessions, olderThan, limit)
}

// PurgeExpiredSessions deletes the unrevoked sessions whose earlier expiry was before the horizon,
// with their tokens.
func (r *Retention) PurgeExpiredSessions(ctx context.Context, olderThan time.Duration, limit int) (int, error) {
	return r.batch(ctx, "purge expired sessions", purgeExpiredSessions, olderThan, limit)
}

// PurgeFlows deletes the flows closed before the horizon, with their challenges and the sends of those.
// It needs the caller's transaction (ErrNoTransaction): it locks the flows, then their challenges
// (G-5), then deletes.
func (r *Retention) PurgeFlows(ctx context.Context, olderThan time.Duration, limit int) (int, error) {
	const op = "purge flows"
	t := txFrom(ctx)
	if t == nil {
		return 0, fmt.Errorf("%s: %w", op, ErrNoTransaction)
	}
	if err := setLockTimeout(ctx, t.tx, purgeLockTimeout); err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	flows, err := lockIDs(ctx, t.tx, lockDueFlows, micros(olderThan), limit)
	if err != nil {
		return 0, fmt.Errorf("%s: lock: %w", op, err)
	}
	if err := deleteFlows(ctx, t.tx, flows); err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	return len(flows), nil
}

// deleteFlows deletes the flows, which the transaction has locked, with what references them. It
// locks their challenges before it deletes a send, as PurgeChallenges does.
func deleteFlows(ctx context.Context, tx bun.Tx, flows []string) error {
	if len(flows) == 0 {
		return nil
	}
	challenges, err := lockIDs(ctx, tx, "SELECT id FROM challenges WHERE flow_id = ANY(?::uuid[]) ORDER BY id FOR UPDATE",
		pgdialect.Array(flows))
	if err != nil {
		return fmt.Errorf("lock challenges: %w", err)
	}
	if err := deleteBy(ctx, tx, "challenge_sends", "challenge_id", challenges); err != nil {
		return err
	}
	if err := deleteBy(ctx, tx, "challenges", "id", challenges); err != nil {
		return err
	}
	return deleteBy(ctx, tx, "flows", "id", flows)
}

// lockIDs runs a locking query of one id column.
func lockIDs(ctx context.Context, tx bun.Tx, query string, args ...any) ([]string, error) {
	var ids []string
	if err := tx.NewRaw(query, args...).Scan(ctx, &ids); err != nil {
		return nil, err
	}
	return ids, nil
}

// deleteBy deletes the rows of table whose column is one of ids.
func deleteBy(ctx context.Context, tx bun.Tx, table, column string, ids []string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE "+column+" = ANY(?::uuid[])", pgdialect.Array(ids)); err != nil {
		return fmt.Errorf("delete %s: %w", table, err)
	}
	return nil
}

// lockDueAccounts locks the accounts deleted while pending, found by the flow that marks them.
const lockDueAccounts = "SELECT a.id FROM flows f JOIN accounts a ON a.id = f.account_id WHERE " + flowIsClosed + " AND " + flowClosedAt +
	" < now() - ? * interval '1 microsecond' AND " + pendingMark + " ORDER BY " + flowClosedAt + " LIMIT ? FOR UPDATE OF a SKIP LOCKED"

// accountTables are the tables that reference accounts and that nothing references, once the
// flows and sessions are gone.
var accountTables = []string{"sign_in_throttles", "recovery_codes", "totp_factors", "password_credentials", "account_roles", "identifiers"}

// PurgeExpiredAccounts deletes the accounts that were deleted while pending, by expiry or by a
// service, before the horizon, with every row that references them. No other account is ever
// deleted. Their audit and outbox rows, which reference nothing, stay. It needs the caller's
// transaction (ErrNoTransaction): it locks the accounts, their flows, challenges and sessions, in
// that order (G-5), each before it deletes what references it.
func (r *Retention) PurgeExpiredAccounts(ctx context.Context, olderThan time.Duration, limit int) (int, error) {
	const op = "purge expired accounts"
	t := txFrom(ctx)
	if t == nil {
		return 0, fmt.Errorf("%s: %w", op, ErrNoTransaction)
	}
	if err := setLockTimeout(ctx, t.tx, purgeLockTimeout); err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	accounts, err := lockIDs(ctx, t.tx, lockDueAccounts, micros(olderThan), limit)
	if err != nil {
		return 0, fmt.Errorf("%s: lock: %w", op, err)
	}
	if len(accounts) == 0 {
		return 0, nil
	}
	if err := deleteAccounts(ctx, t.tx, accounts); err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	return len(accounts), nil
}

// deleteAccounts deletes the accounts, which the transaction has locked, with what references them.
func deleteAccounts(ctx context.Context, tx bun.Tx, accounts []string) error {
	ofAccounts := pgdialect.Array(accounts)
	flows, err := lockIDs(ctx, tx, "SELECT id FROM flows WHERE account_id = ANY(?::uuid[]) ORDER BY id FOR UPDATE", ofAccounts)
	if err != nil {
		return fmt.Errorf("lock flows: %w", err)
	}
	if err := deleteFlows(ctx, tx, flows); err != nil {
		return err
	}
	sessions, err := lockIDs(ctx, tx, "SELECT id FROM sessions WHERE account_id = ANY(?::uuid[]) ORDER BY id FOR UPDATE", ofAccounts)
	if err != nil {
		return fmt.Errorf("lock sessions: %w", err)
	}
	if err := deleteBy(ctx, tx, "refresh_tokens", "session_id", sessions); err != nil {
		return err
	}
	if err := deleteBy(ctx, tx, "sessions", "id", sessions); err != nil {
		return err
	}
	for _, table := range accountTables {
		if err := deleteBy(ctx, tx, table, "account_id", accounts); err != nil {
			return err
		}
	}
	return deleteBy(ctx, tx, "accounts", "id", accounts)
}

// The clearing statements. auth1_app may update these two columns of auth_audit and no other, and
// delete nothing (I-11). The outer condition on at repeats the cut-off so that the planner leaves
// out the partitions that hold only newer rows.
var (
	clearAuditDetails = `UPDATE auth_audit SET ip = NULL, user_agent = NULL
		WHERE at < now() - ?0 * interval '1 microsecond' AND id = ANY(ARRAY(
			SELECT id FROM auth_audit WHERE at < now() - ?0 * interval '1 microsecond' AND (ip IS NOT NULL OR user_agent IS NOT NULL)
			ORDER BY at LIMIT ?1 FOR UPDATE SKIP LOCKED))`
	clearSessionUserAgents = "UPDATE sessions SET user_agent = NULL WHERE id = ANY(ARRAY(" +
		due("sessions", "id", "last_used_at", " AND user_agent IS NOT NULL") + "))"
)

// ClearAuditDetails nulls the IP address and the user agent of the audit rows written before the
// horizon.
func (r *Retention) ClearAuditDetails(ctx context.Context, olderThan time.Duration, limit int) (int, error) {
	return r.batch(ctx, "clear audit details", clearAuditDetails, olderThan, limit)
}

// ClearSessionUserAgents nulls the user agent of the sessions last used before the horizon.
func (r *Retention) ClearSessionUserAgents(ctx context.Context, olderThan time.Duration, limit int) (int, error) {
	return r.batch(ctx, "clear session user agents", clearSessionUserAgents, olderThan, limit)
}

// partitionLockTimeout bounds the wait for auth_audit's lock. Creating a partition locks the table
// against every write, and while it waits behind a long transaction every audited request queues
// behind it (TDD-08 §7).
const partitionLockTimeout = "2s"

// CreateAuditPartitions creates the audit partitions that are missing for this month and the next
// months, UTC, and returns how many. It needs the caller's transaction (ErrNoTransaction), to
// which its lock timeout is confined. With none missing it takes no lock on auth_audit.
func (r *Retention) CreateAuditPartitions(ctx context.Context, months int) (int, error) {
	const op = "create audit partitions"
	t := txFrom(ctx)
	if t == nil {
		return 0, fmt.Errorf("%s: %w", op, ErrNoTransaction)
	}
	if err := setLockTimeout(ctx, t.tx, partitionLockTimeout); err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	var n int
	if err := t.tx.QueryRowContext(ctx, "SELECT auth_audit_create_partitions(?)", months).Scan(&n); err != nil {
		return 0, fmt.Errorf("%s: %w", op, err)
	}
	return n, nil
}

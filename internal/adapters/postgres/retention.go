package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/uptrace/bun"
)

// Retention deletes and clears the rows past the horizons of TDD-01 §5, for the purge and
// detail-clearing jobs. Each method takes one batch: at most limit rows older than olderThan by
// the database's now(), oldest first, and returns how many; a batch shorter than limit is the
// last for now. Rows are taken FOR UPDATE SKIP LOCKED, so a batch never waits for a request, and
// a row that one holds is left for a later run.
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

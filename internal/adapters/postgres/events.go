package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"github.com/arafat-hasan/auth1/internal/app"
)

// EventOutbox implements app.EventOutbox on the outbox table (TDD-06 §3.1). The claim is a lease,
// as the delivery relay's: one short transaction locks and marks the claimed rows, no transaction
// is open while the relay publishes (G-4), and the outcome writes are fenced by the claimed
// attempts. A leased row is unpublished, so the claim query's NOT EXISTS keeps its account's
// later rows back until it is published (I-8). Every time comparison is the database's now().
type EventOutbox struct {
	db  *bun.DB
	uow *UnitOfWork
}

// NewEventOutbox returns the event relay's view of the outbox on db; the claim runs in uow.
func NewEventOutbox(db *bun.DB, uow *UnitOfWork) *EventOutbox {
	return &EventOutbox{db: db, uow: uow}
}

// claimedEvent is a due event row as the claim locks it.
type claimedEvent struct {
	ID             uuid.UUID      `bun:"id"`
	Type           string         `bun:"type"`
	Subject        uuid.UUID      `bun:"subject"`
	AccountVersion int64          `bun:"account_version"`
	Body           string         `bun:"body"`
	TraceContext   sql.NullString `bun:"trace_context"`
	CreatedAt      time.Time      `bun:"created_at"`
	Attempts       int            `bun:"attempts"`
}

// eventClaimQuery is TDD-06 §3.1's: a due event is claimable only when no earlier event of its
// account is unpublished, whether pending, leased, backing off or parked (I-8). It reads the
// partial index outbox_event_pending, for the rows and for the NOT EXISTS.
const eventClaimQuery = `
	SELECT o.id, o.type, o.subject, o.account_version, o.body::text AS body,
	       o.trace_context::text AS trace_context, o.created_at, o.attempts
	FROM outbox o
	WHERE o.destination = 'event' AND o.published_at IS NULL AND o.parked_at IS NULL
	  AND o.next_attempt_at <= now()
	  AND NOT EXISTS (
	      SELECT 1 FROM outbox p
	      WHERE p.destination = 'event' AND p.subject = o.subject
	        AND p.published_at IS NULL AND p.account_version < o.account_version)
	ORDER BY o.created_at
	LIMIT ?
	FOR UPDATE OF o SKIP LOCKED`

// Claim implements app.EventOutbox.
func (o *EventOutbox) Claim(ctx context.Context, n int, leaseFor time.Duration) (app.EventClaim, error) {
	var out app.EventClaim
	err := o.uow.Do(ctx, func(ctx context.Context) error {
		out = app.EventClaim{}
		db := Conn(ctx, o.db)
		var rows []claimedEvent
		if err := db.NewRaw(eventClaimQuery, n).Scan(ctx, &rows); err != nil {
			return fmt.Errorf("claim events: %w", err)
		}
		out.Locked = len(rows)
		if len(rows) == 0 {
			return nil
		}
		var lease time.Time
		if err := db.NewRaw("SELECT now() + ? * interval '1 microsecond'", leaseFor.Microseconds()).Scan(ctx, &lease); err != nil {
			return fmt.Errorf("lease events: %w", err)
		}
		leased := make([]uuid.UUID, 0, len(rows))
		for _, r := range rows {
			row := app.EventRow{
				ID: r.ID, Type: r.Type, AccountID: r.Subject, AccountVersion: r.AccountVersion,
				Time: r.CreatedAt.UTC(), Data: json.RawMessage(r.Body),
			}
			if r.TraceContext.Valid {
				var tc struct {
					TraceParent string `json:"traceparent"`
					TraceState  string `json:"tracestate"`
				}
				// A trace context that does not decode is dropped: it only links spans.
				if json.Unmarshal([]byte(r.TraceContext.String), &tc) == nil {
					row.TraceParent, row.TraceState = tc.TraceParent, tc.TraceState
				}
			}
			leased = append(leased, r.ID)
			out.Rows = append(out.Rows, app.ClaimedEvent{Row: row, Attempt: r.Attempts + 1, Lease: lease})
		}
		if _, err := db.NewRaw(`
			UPDATE outbox SET attempts = attempts + 1, next_attempt_at = ?
			WHERE id = ANY(?)`, lease, pgdialect.Array(leased)).Exec(ctx); err != nil {
			return fmt.Errorf("lease events: %w", err)
		}
		return nil
	})
	if err != nil {
		return app.EventClaim{}, err
	}
	return out, nil
}

// Publish implements app.EventOutbox.
func (o *EventOutbox) Publish(ctx context.Context, c app.ClaimedEvent) error {
	return o.finish(ctx, c, "published_at = now(), last_error = NULL")
}

// Retry implements app.EventOutbox.
func (o *EventOutbox) Retry(ctx context.Context, c app.ClaimedEvent, delay time.Duration, reason string) error {
	return o.finish(ctx, c, "next_attempt_at = now() + ? * interval '1 microsecond', last_error = ?",
		delay.Microseconds(), reason)
}

// Defer implements app.EventOutbox: the claim's attempt is given back.
func (o *EventOutbox) Defer(ctx context.Context, c app.ClaimedEvent, delay time.Duration, reason string) error {
	return o.finish(ctx, c, "attempts = attempts - 1, next_attempt_at = now() + ? * interval '1 microsecond', last_error = ?",
		delay.Microseconds(), reason)
}

// Park implements app.EventOutbox.
func (o *EventOutbox) Park(ctx context.Context, c app.ClaimedEvent, reason string) error {
	return o.finish(ctx, c, "parked_at = now(), last_error = ?", reason)
}

// finish applies set to the claimed row while it is still leased to c, or returns
// app.ErrClaimLost.
func (o *EventOutbox) finish(ctx context.Context, c app.ClaimedEvent, set string, args ...any) error {
	return finishLeased(ctx, Conn(ctx, o.db), "event", c.Row.ID, c.Attempt, c.Lease, set, args...)
}

// The event backlog queries. Each reads one partial index (outbox_event_pending, outbox_parked):
// their WHERE clauses must imply the indexes'.
const (
	eventAgeQuery = `
		SELECT extract(epoch FROM now() - min(created_at)) FROM outbox
		WHERE destination = 'event' AND published_at IS NULL AND parked_at IS NULL`
	eventParkedQuery = `
		SELECT count(*) FROM outbox
		WHERE destination = 'event' AND published_at IS NULL AND parked_at IS NOT NULL`
)

// Stats implements app.EventOutbox.
func (o *EventOutbox) Stats(ctx context.Context) (app.OutboxStats, error) {
	var age sql.NullFloat64
	var parked int
	db := Conn(ctx, o.db)
	if err := db.NewRaw(eventAgeQuery).Scan(ctx, &age); err != nil {
		return app.OutboxStats{}, fmt.Errorf("read event backlog: %w", err)
	}
	if err := db.NewRaw(eventParkedQuery).Scan(ctx, &parked); err != nil {
		return app.OutboxStats{}, fmt.Errorf("read parked events: %w", err)
	}
	return app.OutboxStats{OldestAge: time.Duration(age.Float64 * float64(time.Second)), Parked: parked}, nil
}

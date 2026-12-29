package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/uptrace/bun"

	"github.com/arafat-hasan/auth1/internal/app"
)

// SMSBudget implements app.SMSBudget on sms_budget, one row an hour (TDD-07 §6). The hour is the
// database's, in UTC.
type SMSBudget struct {
	db    *bun.DB
	limit int
}

// NewSMSBudget returns the budget of limit messages an hour (rate_limits.sms_budget_per_hour) on db.
func NewSMSBudget(db *bun.DB, limit int) *SMSBudget { return &SMSBudget{db: db, limit: limit} }

// untilNextHour is the time to the next hour's budget, in microseconds. now() is the transaction's
// start, so the hour is the same in every statement of one, and the rest of it is above 0.
const untilNextHour = `(extract(epoch FROM date_trunc('hour', now(), 'UTC') + interval '1 hour' - now()) * 1000000)::bigint`

// Take implements app.SMSBudget with one statement. The upsert waits for a concurrent taker of the
// hour and then sees its count, so the row never passes the limit; it changes no row, and grants
// nothing, when the hour is spent.
func (b *SMSBudget) Take(ctx context.Context, n int) (app.SMSGrant, error) {
	t := txFrom(ctx)
	if t == nil {
		return app.SMSGrant{}, fmt.Errorf("take sms budget: %w", ErrNoTransaction)
	}
	var (
		g     app.SMSGrant
		reset int64
	)
	err := t.tx.QueryRowContext(ctx, `WITH taken AS (
		INSERT INTO sms_budget AS b (hour, sent)
		SELECT date_trunc('hour', now(), 'UTC'), least(?0::int, ?1::int) WHERE least(?0::int, ?1::int) > 0
		ON CONFLICT (hour) DO UPDATE SET sent = least(b.sent + ?0::int, ?1::int) WHERE b.sent < ?1::int
		RETURNING new.sent - coalesce(old.sent, 0) AS granted)
		SELECT coalesce((SELECT granted FROM taken), 0), `+untilNextHour, n, b.limit).Scan(&g.Granted, &reset)
	if err != nil {
		return app.SMSGrant{}, fmt.Errorf("take sms budget: %w", err)
	}
	t.smsBudget = true
	g.Reset = time.Duration(reset) * time.Microsecond
	return g, nil
}

// Left implements app.SMSBudget.
func (b *SMSBudget) Left(ctx context.Context) (app.SMSLeft, error) {
	var (
		l     app.SMSLeft
		reset int64
	)
	err := Conn(ctx, b.db).QueryRowContext(ctx, `SELECT greatest(0, ?0::int - coalesce(
		(SELECT sent FROM sms_budget WHERE hour = date_trunc('hour', now(), 'UTC')), 0)), `+untilNextHour,
		b.limit).Scan(&l.Left, &reset)
	if err != nil {
		return app.SMSLeft{}, fmt.Errorf("read sms budget: %w", err)
	}
	l.Limit, l.Reset = b.limit, time.Duration(reset)*time.Microsecond
	return l, nil
}

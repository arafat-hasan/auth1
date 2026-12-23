package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// PurgeJob is the purge job's name: its metric label and log field (TDD-08 §7).
const PurgeJob = "purge"

// The horizons that are fixed in the design rather than configured (TDD-01 §5), and the rows per
// batch: fewer for a row whose children multiply.
const (
	throttleRetention  = 90 * 24 * time.Hour
	smsBudgetRetention = 30 * 24 * time.Hour

	purgeBatch       = 500
	purgeParentBatch = 100
)

// PurgeStore deletes what is past retention. Each method takes one batch: at most limit rows
// older than olderThan by the store's own clock, returning how many; it waits for no row that
// another transaction holds. Purge calls each in a transaction of its own.
type PurgeStore interface {
	// PurgeExpiredAccounts deletes the accounts deleted while pending, and what references them.
	PurgeExpiredAccounts(ctx context.Context, olderThan time.Duration, limit int) (int, error)
	// PurgeChallenges deletes closed challenges, with their sends.
	PurgeChallenges(ctx context.Context, olderThan time.Duration, limit int) (int, error)
	// PurgeFlows deletes closed flows, with their challenges.
	PurgeFlows(ctx context.Context, olderThan time.Duration, limit int) (int, error)
	// PurgeRevokedSessions deletes revoked sessions, with their refresh tokens.
	PurgeRevokedSessions(ctx context.Context, olderThan time.Duration, limit int) (int, error)
	// PurgeExpiredSessions deletes sessions that expired unrevoked, with their refresh tokens.
	PurgeExpiredSessions(ctx context.Context, olderThan time.Duration, limit int) (int, error)
	PurgeIdempotencyKeys(ctx context.Context, olderThan time.Duration, limit int) (int, error)
	PurgeClientAssertions(ctx context.Context, olderThan time.Duration, limit int) (int, error)
	// PurgeOutbox deletes published rows only.
	PurgeOutbox(ctx context.Context, olderThan time.Duration, limit int) (int, error)
	PurgeThrottles(ctx context.Context, olderThan time.Duration, limit int) (int, error)
	PurgeSMSBudget(ctx context.Context, olderThan time.Duration, limit int) (int, error)
}

// PurgeWindows are the configured horizons (retention.*).
type PurgeWindows struct {
	ExpiredRegistrations time.Duration
	ClosedChallenges     time.Duration // flows too
	EndedSessions        time.Duration // revoked or expired
	IdempotencyKeys      time.Duration
	PublishedOutbox      time.Duration
}

// purgeKind is one kind of row to purge.
type purgeKind struct {
	name      string
	take      func(ctx context.Context, olderThan time.Duration, limit int) (int, error)
	olderThan time.Duration
	limit     int
}

// Purge is the leader-elected job that deletes the rows past the horizons of TDD-01 §5. Every
// batch is one short transaction that re-reads its rows under their locks, so two leaders that
// briefly overlap delete nothing twice and never wait for each other in a circle.
type Purge struct {
	uow    UnitOfWork
	kinds  []purgeKind
	logger *slog.Logger
}

// NewPurge returns the job, or an error for a missing dependency or a window not above 0.
func NewPurge(uow UnitOfWork, store PurgeStore, w PurgeWindows, logger *slog.Logger) (*Purge, error) {
	switch {
	case uow == nil:
		return nil, errors.New("purge: no unit of work")
	case store == nil:
		return nil, errors.New("purge: no store")
	case logger == nil:
		return nil, errors.New("purge: no logger")
	}
	for _, c := range []struct {
		name string
		d    time.Duration
	}{
		{"expired registrations", w.ExpiredRegistrations}, {"closed challenges", w.ClosedChallenges},
		{"ended sessions", w.EndedSessions}, {"idempotency keys", w.IdempotencyKeys}, {"published outbox", w.PublishedOutbox},
	} {
		if c.d <= 0 {
			return nil, fmt.Errorf("purge: %s kept for %v, want above 0", c.name, c.d)
		}
	}
	return &Purge{uow: uow, logger: logger, kinds: []purgeKind{
		{"accounts", store.PurgeExpiredAccounts, w.ExpiredRegistrations, purgeParentBatch},
		{"challenges", store.PurgeChallenges, w.ClosedChallenges, purgeBatch},
		{"flows", store.PurgeFlows, w.ClosedChallenges, purgeBatch},
		{"revoked sessions", store.PurgeRevokedSessions, w.EndedSessions, purgeParentBatch},
		{"expired sessions", store.PurgeExpiredSessions, w.EndedSessions, purgeParentBatch},
		{"idempotency keys", store.PurgeIdempotencyKeys, w.IdempotencyKeys, purgeBatch},
		// An assertion's row already outlives the assertion by the clock leeway (TDD-05 §2).
		{"client assertions", store.PurgeClientAssertions, 0, purgeBatch},
		{"outbox", store.PurgeOutbox, w.PublishedOutbox, purgeBatch},
		{"throttles", store.PurgeThrottles, throttleRetention, purgeBatch},
		{"sms budget", store.PurgeSMSBudget, smsBudgetRetention, purgeBatch},
	}}, nil
}

// Run purges each kind until a batch comes back short. A kind that fails fails the run, but the
// others still run; a context that ends stops the run after the batch in hand.
func (p *Purge) Run(ctx context.Context) error {
	var errs []error
	for _, k := range p.kinds {
		if ctx.Err() != nil {
			break
		}
		total := 0
		err := drain(ctx, k.limit, func(ctx context.Context, limit int) (int, error) {
			n := 0
			err := p.uow.Do(ctx, func(ctx context.Context) error {
				var err error
				n, err = k.take(ctx, k.olderThan, limit)
				return err
			})
			if err != nil {
				return 0, err
			}
			total += n
			return n, nil
		})
		if total > 0 {
			p.logger.LogAttrs(ctx, slog.LevelInfo, "rows purged", slog.String("job", PurgeJob),
				slog.String("kind", k.name), slog.Int("count", total))
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", k.name, err))
		}
	}
	if err := errors.Join(append(errs, ctx.Err())...); err != nil {
		return fmt.Errorf("%s: %w", PurgeJob, err)
	}
	return nil
}

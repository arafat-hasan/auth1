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
// batch, not counting those that reference them: fewer accounts and sessions, which have the most.
const (
	throttleRetention  = 90 * 24 * time.Hour
	smsBudgetRetention = 30 * 24 * time.Hour

	purgeBatch       = 500
	purgeParentBatch = 100
)

// PurgeStore deletes what is past retention. Each method takes one batch: at most limit rows
// older than olderThan by the store's own clock, returning how many; it skips a due row that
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

// PurgeWindows are the configured horizons (retention.*). That each outlasts what reads the rows is
// config.Validate's to check (TDD-08 §3.1).
type PurgeWindows struct {
	ExpiredRegistrations time.Duration
	ClosedChallenges     time.Duration // flows too
	EndedSessions        time.Duration // revoked or expired
	IdempotencyKeys      time.Duration
	PublishedOutbox      time.Duration
}

// Purge is the leader-elected job that deletes the rows past the horizons of TDD-01 §5. Every
// batch is one short transaction that re-reads its rows under their locks, so two leaders that
// briefly overlap delete nothing twice and never wait for each other in a circle.
type Purge struct {
	uow    UnitOfWork
	kinds  []retentionKind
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
	return &Purge{uow: uow, logger: logger, kinds: []retentionKind{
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
	return runRetention(ctx, p.uow, p.kinds, p.logger, PurgeJob, "rows purged")
}

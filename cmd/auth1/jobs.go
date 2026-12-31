package main

import (
	"log/slog"
	"time"

	"github.com/uptrace/bun"
	"go.opentelemetry.io/otel/trace"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/telemetry"
	"github.com/arafat-hasan/auth1/internal/worker/jobs"
)

// The advisory lock ids of the leader-elected jobs (TDD-08 §7). An id is never reused.
const (
	lockFlowExpiry       int32 = 1
	lockSuccessorErasure int32 = 2
	lockPurge            int32 = 3
	lockDetailClearing   int32 = 4
	lockAuditPartitions  int32 = 5
	lockBootstrap        int32 = 6
)

// The jobs' intervals (TDD-08 §7).
const (
	flowExpiryEvery       = time.Minute
	successorErasureEvery = 30 * time.Second
	purgeEvery            = time.Hour
	detailClearingEvery   = time.Hour
	// Hourly, though a partition is needed once a month: a run that fails, or that finds the lock
	// still held by an instance that is stopping, is tried again only after the interval.
	auditPartitionsEvery = time.Hour
)

// jobParts are what the jobs are built from.
type jobParts struct {
	cfg      *config.Config
	db       *bun.DB
	keys     *cryptoKeys
	metrics  *telemetry.Metrics
	outcomes app.Metrics
	tracing  trace.TracerProvider
	logger   *slog.Logger
	// bootstrap is nil when bootstrap.emails_file names no address.
	bootstrap *app.Bootstrap
	// every, when above 0, replaces the interval of every periodic job (tests); a once job stays
	// once.
	every time.Duration
}

// newJobs builds the leader-elected jobs and the leader connection that elects them (TDD-08 §7,
// §8). The caller runs the scheduler and closes the leader after it has stopped.
func newJobs(p jobParts) (*jobs.Scheduler, *postgres.Leader, error) {
	leader, err := postgres.NewLeader(p.cfg.Database, p.cfg.App.Environment, p.logger)
	if err != nil {
		return nil, nil, err
	}
	bidx, err := crypto.NewBlindIndex(p.keys.blindIndex)
	if err != nil {
		return nil, nil, err
	}
	fc := crypto.NewFieldCrypto(p.keys.fields)
	flows := postgres.NewFlows(p.db, fc, bidx, p.outcomes)
	uow := postgres.NewUnitOfWork(p.db, p.cfg.Database.AcquireTimeout, p.tracing)
	expiry, err := app.NewFlowExpiry(app.FlowExpiryDeps{
		UnitOfWork: uow,
		Accounts:   postgres.NewAccounts(p.db, fc, bidx), Flows: flows, Expiring: flows,
		Outbox: postgres.NewOutbox(p.db, system.UUIDv7{}), Audit: postgres.NewAudit(p.db), Metrics: p.outcomes, Logger: p.logger,
	}, app.DefaultExpiryBatch)
	if err != nil {
		return nil, nil, err
	}
	erasure, err := app.NewSuccessorErasure(postgres.NewSessions(p.db, fc), p.cfg.Tokens.RefreshReuseGrace, p.logger)
	if err != nil {
		return nil, nil, err
	}
	retention, kept := postgres.NewRetention(p.db), p.cfg.Retention
	purge, err := app.NewPurge(uow, retention, app.PurgeWindows{
		ExpiredRegistrations: kept.ExpiredRegistrations, ClosedChallenges: kept.ClosedChallenges,
		EndedSessions: kept.RevokedSessions, IdempotencyKeys: kept.IdempotencyKeys, PublishedOutbox: kept.PublishedOutbox,
	}, p.logger)
	if err != nil {
		return nil, nil, err
	}
	clearing, err := app.NewDetailClearing(uow, retention, kept.AuditClientDetails, p.logger)
	if err != nil {
		return nil, nil, err
	}
	partitions, err := app.NewAuditPartitions(uow, retention, p.logger)
	if err != nil {
		return nil, nil, err
	}
	lastSuccess, err := p.metrics.Gauge("auth1_job_last_success_timestamp")
	if err != nil {
		return nil, nil, err
	}
	every := func(d time.Duration) time.Duration {
		if p.every > 0 && d > 0 {
			return p.every
		}
		return d
	}
	list := []jobs.Job{
		{Name: app.FlowExpiryJob, Lock: lockFlowExpiry, Every: every(flowExpiryEvery), Run: expiry.Run},
		{Name: app.SuccessorErasureJob, Lock: lockSuccessorErasure, Every: every(successorErasureEvery), Run: erasure.Run},
		{Name: app.PurgeJob, Lock: lockPurge, Every: every(purgeEvery), Run: purge.Run},
		{Name: app.DetailClearingJob, Lock: lockDetailClearing, Every: every(detailClearingEvery), Run: clearing.Run},
		{Name: app.AuditPartitionsJob, Lock: lockAuditPartitions, Every: every(auditPartitionsEvery), Run: partitions.Run},
	}
	if p.bootstrap != nil {
		// Once per leader, tried again until it succeeds (TDD-02 §8.1).
		list = append(list, jobs.Job{Name: app.BootstrapJob, Lock: lockBootstrap, Run: p.bootstrap.Run})
	}
	sched, err := jobs.New(jobs.Options{Elector: leader, Logger: p.logger, LastSuccess: lastSuccess, Jobs: list})
	if err != nil {
		return nil, nil, err
	}
	return sched, leader, nil
}

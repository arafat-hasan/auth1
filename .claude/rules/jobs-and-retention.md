---
paths:
  - "internal/worker/jobs/**"
  - "internal/app/{expiry,purge,retention,detailclearing,auditpartitions,successors}*.go"
  - "internal/adapters/postgres/{leader,retention,flows_expiry}*.go"
  - "internal/config/retention*.go"
  - "cmd/auth1/{jobs,expiry,retention}*.go"
  - "migrations/**"
---

# Jobs, flow expiry and retention

## Jobs (TDD-08 §7, TDD-02 §2.5)

- `internal/worker/jobs.Scheduler` (`jobs.New(Options)`, `Run`) runs each `jobs.Job{Name, Lock, Every, Run}`
  (`Lock` above 0) only on the instance that leads its lock: at start, then every `Every` (0: once, when
  first leading, retried with a growing wait until a run succeeds, for bootstrap); a run is never overlapped
  by its own next one (missed ticks drop), is cancelled when `Lead`, re-checked every `CheckEvery` (5 s) and
  bounded by it, says false or errs, and records `auth1_job_last_success_timestamp{job_name=<Name>}` when it
  returns nil with the lead held.
- The elector is `postgres.Leader`: session-level `pg_try_advisory_lock(postgres.JobLockClass, <Lock>)` on
  one pgx connection of its own per instance (so `max_conns` + 3 connections); a failed query (lost
  connection, ended ctx) or a held lock gone drops the connection and every lock, `Lead` returns false with
  the error and reconnects at its next call; after `Close` it leads nothing.
- Adding a job: a `Run func(ctx) error` that stays correct if two leaders briefly overlap (re-check under
  row locks, `SKIP LOCKED`), a new lock id in `cmd/auth1/jobs.go` (ids are never reused), and its entry in
  `newJobs`.
- `serveDeps.jobEvery` replaces every periodic job's interval in serve tests (`fastJobs`,
  `startRegServerWith`); by default flow expiry runs at start and then every minute.
- The first job is `app.FlowExpiry` (`app.FlowExpiryJob = "flow-expiry"`, its metric label and its system
  actor id): first `CloseExpiredChallenges` (by purpose, for the counter); then, per pending account whose
  `registration` or `invitation` flow expired (`app.ExpiringFlows.ExpiredPending`, unlocked), one
  transaction locks the account, then the flow (`LockExpired`), `Cancel`s it `expired`, applies
  `account.Expire` (identifiers retired, I-12; `deleted`; nothing else erased), emits
  `account.registration_expired` and audits `registration.expire`; then `CloseExpired` closes the other
  expired flows.
- The first and the last are `SKIP LOCKED` statements without the account lock, moving no version.
- A store failure (UNAVAILABLE, ended ctx) ends the pass; a skip is exactly `errSkip`, so a rollback failure
  joined to it is reported.

## Retention (TDD-01 §5, TDD-08 §7)

- three jobs over `postgres.Retention`, wired in `cmd/auth1/jobs.go`: `app.Purge` (`purge`, lock 3, hourly),
  `app.DetailClearing` (`audit-detail-clearing`, lock 4, hourly) and `app.AuditPartitions`
  (`audit-partitions`, lock 5, hourly, since a missed or failed run waits a whole interval: this month and
  the next 2).
- Each purge and clearing method takes one batch, `(ctx, olderThan, limit)`, by the database's `now()`, `FOR
  UPDATE SKIP LOCKED`; `runRetention` repeats it, a transaction each, until a batch is short, logs `kind`
  and `count`, logs a failed kind at once (`retention kind failed`: the scheduler drops the error of a
  cancelled run), and lets the other kinds run when one fails.
- The rules for a new statement: `= ANY(ARRAY(SELECT … LIMIT ? FOR UPDATE SKIP LOCKED))` (a join to a CTE
  scans the table), an index on the cut-off column, parents locked before children are deleted (G-5), and an
  entry in `retentionStatements` (`TestRetentionPlans`).
- A new table that references `accounts`, `flows`, `challenges` or `sessions` must be deleted in
  `retention.go` (`accountTables`, `deleteFlows`, `deleteAccounts`, and for a child of `challenges` or
  `sessions` also the `deleteDueWith` statements, which take one child table and which no test checks for a
  new one), or the purge fails on its foreign key; `TestPurgeExpiredAccounts` finds the tables from the
  catalogue and fails until `fill` has a row in it.
- Only an account deleted while `pending` is ever deleted: `pendingMark` finds it by a `registration` or
  `invitation` flow whose `cancelled_at` equals the account's `status_changed_at`, so whatever closes a
  pending account must cancel its flow and call `Accounts.ApplyStatus` in one transaction, or its rows stay
  for ever; the flow purge leaves such a flow alone.
- A closed challenge is purged only once its flow has closed, since a resend and a reset read it.
- The purge takes account locks without `GetForUpdate`, so it moves no version, and writes no event or audit
  row.
- `config.Validate` refuses a retention shorter than what reads the rows (`internal/config/retention.go`;
  `revoked_sessions` has no minimum); a new reader of old rows adds its minimum there.
- Unpublished outbox rows are never purged, and audit rows never deleted: `auth1_app` may update only their
  `ip` and `user_agent` (I-11).
- Tests: `internal/adapters/postgres/retention_*_test.go` (`retentionDB`), `internal/app/purge_pg_test.go`
  (overlapping leaders, purges beside requests) and `cmd/auth1/retention_test.go`.

---
paths:
  - "internal/telemetry/**"
  - "internal/adapters/metrics/**"
  - "internal/worker/stats/**"
  - "internal/app/metrics*.go"
  - "cmd/auth1/metrics*.go"
  - "internal/testing/fakes/metrics*.go"
  - "deploy/prometheus/**"
  - "test/deploy/alerts_test.go"
---

# Metrics and alerts

## Metrics and alerts (TDD-08 §5.2, §5.4)

- "What counts" in §5.2 is the rule for each outcome.
- Use cases count through `app.Metrics` (`internal/adapters/metrics`, built by `newOutcomes`;
  `fakes.NewMetrics`, `wantCounted` in tests): inside a transaction always with `app.AfterCommit(ctx, fn)`,
  which runs `fn` after `COMMIT`, with a context outside the transaction, and drops it on a rollback, to a
  savepoint too; after `Do` directly.
- A challenge is closed through `Challenges.consume` / `exhaust` / `expire` and an OTP tried with
  `Challenges.tryOTP`, which count, not `Flows.CloseChallenge` (but for a resume code never sent, which
  counts nothing); the challenges past their expiry that close with their flow are counted by
  `postgres.Flows` itself; a refused TOTP or recovery code through `SecondFactor.FailCode`; a sign-in's
  refusal by the deferred `SignIn.countRefusal`, set once the client is known and the per-IP limits have
  passed.
- Every counter starts with all its series at 0: the adapter's own, the others in `startCounters`
  (`cmd/auth1/metrics.go`), where a new counter or label value goes; an unknown client or value makes no
  series, and an unknown value panics in the fake.
- `internal/worker/stats` reads `auth1_expired_flow_age_seconds` and `auth1_dependency_up{dependency}` (the
  readiness checks, by `health.Checker.Check`) on every replica; the gauges read from the database keep
  their last value in an outage, so an alert on one needs `Auth1PostgresDown` beside it.
- The label of a job is `job_name` (`job` is the scrape's).
- `TestMetricsComplete` (`cmd/auth1`) scrapes a fresh start and traffic for the whole catalogue.
- `deploy/prometheus` has the rules; a new alert needs its row in §5.4, a runbook file named in §6 and a
  firing and a silent case in `tests/`, and a new periodic job its name in both job alerts
  (`test/deploy/alerts_test.go`).

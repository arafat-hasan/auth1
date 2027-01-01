---
name: add-job
description: Adds a leader-elected background job to auth1's scheduler, with its lock id, metric, alerts and tests. Use when adding periodic or start-up work that one replica must do.
---

# Add a job

Background: TDD-08 §7, `.claude/rules/jobs-and-retention.md` and `.claude/rules/metrics.md`.

1. **Design first.** Add the job's row to the table in TDD-08 §7: name, interval, leader, what it does.
2. **Write the use case** in `internal/app`, with a `Run(ctx) error` and an exported name constant beside it, as
   `app.PurgeJob`. The name is the job's metric label. It must:
   - stay correct when two leaders overlap for a moment: check again under the row locks, or `SKIP LOCKED`;
   - work in batches, a transaction each, and stop when its context ends;
   - return an error when it did not do its work: nil records a success, which the alerts watch.
3. **Wire it** in `cmd/auth1/jobs.go`: the next lock id (**never one used before**, even by a job since removed), the
   interval, and the entry in `newJobs`, with the interval through `every(…)` so that tests can shorten it. `Every: 0`
   runs once for each leader, until it succeeds.
4. **Alerts**, for a periodic job, in `deploy/prometheus/alerts.rules.yaml`: its name in `Auth1JobStalled`, under the
   threshold that fits its interval, and in `Auth1JobNeverSucceeded`; a firing and a silent case in
   `deploy/prometheus/tests/jobs.test.yaml`; its name in `TestJobAlertsCoverPeriodicJobs`. Update
   `docs/runbooks/job-stalled.md`.
5. **Tests:** the use case against PostgreSQL, two overlapping runs, a run whose context ends, and the job through
   `serve` with `fastJobs`.
6. **Run:**

   ```bash
   AUTH1_REQUIRE_DOCKER=1 go test -race ./internal/app ./internal/worker/jobs ./test/deploy
   make check-alerts
   ```

   and the job's own tests in `cmd/auth1` with `-run`: the whole package takes up to 30 minutes.

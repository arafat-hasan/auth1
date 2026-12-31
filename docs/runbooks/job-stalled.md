# Job stalled

Alerts: `Auth1JobStalled`, `Auth1JobNeverSucceeded`. For flows that stay open, see
[Expiry job stalled](expiry-job-stalled.md).

## What it means

A periodic job has not succeeded for too long, or never since the replicas started. One replica runs each
job, the one that holds its lock. `job_name` says which:

| `job_name` | Lock | Every | If it does not run |
|---|---|---|---|
| `audit-partitions` | 5 | 1 h | **Has a deadline.** It creates the audit log's partitions for this month and the next 2. When the last one's month ends, no audit row can be written, and every request that writes one fails: sign-in, registration, nearly all |
| `flow-expiry` | 1 | 1 min | Unfinished registrations keep their identifiers reserved |
| `successor-erasure` | 2 | 30 s | Encrypted successors of refresh tokens stay longer than their window (I-13) |
| `purge` | 3 | 1 h | Old rows stay, and tables grow |
| `audit-detail-clearing` | 4 | 1 h | IP addresses and user agents are kept longer than `retention.audit_client_details`: a privacy promise |

## Confirm

Seconds since each job's last success:

```promql
time() - max by (job_name) (auth1_job_last_success_timestamp)
```

The cause, from the leader:

```bash
kubectl logs -l app.kubernetes.io/component=server -c auth1 --prefix --since=6h --tail=-1 | grep -E 'job (run|leader|leadership)|retention kind failed|leader connection'
```

- `"msg":"job run failed"` with `job` and `error`: it ran and failed.
- `"msg":"retention kind failed"` with `job`, `kind` and `error`: one kind of row failed in `purge` or `audit-detail-clearing`; the others went on.
- `"msg":"job run cancelled: lead lost"` or `"msg":"job leader check failed"`: the leader lost its database connection.
- `"msg":"job leadership acquired"` names the job and the pod that took it.

Which partitions exist:

```sql
-- role: auth1_app
SELECT c.relname
FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
WHERE i.inhparent = 'auth_audit'::regclass
ORDER BY c.relname;
```

The name ends in the year and month. **If this month's is missing, requests fail now:** go to step 1.

## Act

1. **`audit-partitions`, with this month's or next month's partition missing:** create them by hand. This
   writes, so switch the read-only session of [Query the database](README.md#query-the-database) over
   first. Type these as `auth1_app`:

   ```text
   SET default_transaction_read_only = off;
   SET lock_timeout = '2s';
   SELECT auth_audit_create_partitions(2);
   ```

   **Do not leave out the `lock_timeout`.** Without it the command waits behind any transaction that reads the
   audit log, and every request that writes an audit row waits behind the command.

   It returns how many it created, and can be run again. `lock timeout` means that a transaction holds the
   table: wait a moment and repeat it, or find that transaction (step 3).
2. **The log has an `error`:** go by it. `SQLSTATE 57014` is a cancelled statement, `55P03` a lock that was
   not free in time, `42501` a missing grant: a migration has not run or the roles were changed by hand.
3. **No error, and no success:** who leads, and what the transactions wait for:

   ```sql
   -- role: auth1_app
   SELECT l.objid AS job_lock, l.pid, a.client_addr, a.backend_start
   FROM pg_locks l JOIN pg_stat_activity a USING (pid)
   WHERE l.locktype = 'advisory' AND l.classid = 1785684595 AND l.granted
   ORDER BY l.objid;
   ```

   ```sql
   -- role: auth1_app
   SELECT pid, state, wait_event_type, now() - xact_start AS open_for, pg_blocking_pids(pid) AS blocked_by
   FROM pg_stat_activity
   WHERE usename = 'auth1_app' AND xact_start IS NOT NULL AND pid <> pg_backend_pid()
   ORDER BY xact_start;
   ```

4. Give the jobs to another replica: `kubectl delete pod <pod>` for the leader, or
   `kubectl rollout restart deployment/auth1`. A new leader runs an hourly job **at its start or at most an
   hour later**, so frequent restarts can delay one: do not restart again within the hour.
5. `Auth1JobNeverSucceeded` on a deployment that Prometheus has only just begun to scrape clears by itself.

Do not delete old rows with SQL in place of `purge`: their order matters, and the audit log is never
deleted.

## Verify

- The first expression is below 90 for `flow-expiry` and `successor-erasure`, and below 3700 for the others. An hourly job can take an hour to show it.
- The partition query lists this month and the next 2.
- `"msg":"audit partitions created"` appears when the job made any.

## Roll back

Nothing to undo: an extra partition does no harm. Close the psql session that you switched to writing.

## Escalate

- The auth1 owner: any `error` you cannot place; **at once** if this month's partition is missing and cannot be created.
- The database team: locks held by other sessions.
- Whoever answers for privacy, if `audit-detail-clearing` has not run for days.

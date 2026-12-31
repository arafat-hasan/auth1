# Expiry job stalled

Alert: `Auth1ExpiryJobStalled`.

## What it means

Once a minute one replica closes the flows whose time is over: registrations never finished, sign-ins
half done, resets not used. A flow that expired more than an hour ago is still open.

An expired flow cannot be used, so nothing is insecure. But a registration that was never finished keeps
its **email address or phone number reserved**: its owner cannot register again. Rows pile up too.

## Confirm

```promql
max(auth1_expired_flow_age_seconds)
```

It keeps its last value while the database is down: if `Auth1PostgresDown` fires too, start with
[PostgreSQL down](postgres-down.md).

Does the job run at all? Seconds since its last success; 60 is normal:

```promql
time() - max(auth1_job_last_success_timestamp{job_name="flow-expiry"})
```

What is left open:

```sql
-- role: auth1_app
SELECT kind, count(*), min(expires_at) AS oldest
FROM flows
WHERE completed_at IS NULL AND cancelled_at IS NULL AND expires_at < now() - interval '5 minutes'
GROUP BY kind
ORDER BY oldest;
```

What the leader says:

```bash
kubectl logs -l app.kubernetes.io/component=server -c auth1 --prefix --since=1h --tail=-1 | grep -E 'flow expiry failed|job (run|leader|leadership)|leader connection'
```

## Act

1. **`"msg":"flow expiry failed"`:** one registration cannot be closed, and the others go on. The `error`
   names the cause, the `account_id` the account. If a transaction holds a lock, find it with the query
   in step 3. Anything else is a bug or damaged data: escalate with the line.
2. **`"msg":"job run failed"` with `"job":"flow-expiry"`:** the whole run failed. `error` is usually the
   database's: go by it.
3. **No failure, and no recent success:** no replica leads the job, or its run hangs. Who leads:

   ```sql
   -- role: auth1_app
   SELECT l.objid AS job_lock, l.pid, a.client_addr, a.backend_start
   FROM pg_locks l JOIN pg_stat_activity a USING (pid)
   WHERE l.locktype = 'advisory' AND l.classid = 1785684595 AND l.granted
   ORDER BY l.objid;
   ```

   Job lock 1 is this job; `client_addr` is the leader's pod address (`kubectl get pods -o wide`), unless
   a proxy is between. What the service's transactions wait for:

   ```sql
   -- role: auth1_app
   SELECT pid, state, wait_event_type, now() - xact_start AS open_for, pg_blocking_pids(pid) AS blocked_by
   FROM pg_stat_activity
   WHERE usename = 'auth1_app' AND xact_start IS NOT NULL AND pid <> pg_backend_pid()
   ORDER BY xact_start;
   ```

4. Give the job to another replica: delete the leader's pod. The others serve meanwhile, and one takes
   the lock within a minute.

   ```bash
   kubectl delete pod <pod>
   ```

   If you cannot tell which leads: `kubectl rollout restart deployment/auth1`.

Do not close flows or change accounts with SQL: the job also releases the identifiers, writes the event
and the audit entry.

## Verify

- `max(auth1_expired_flow_age_seconds)` is below 120 within 2 minutes, and the seconds since the last success below 90.
- The query of the open flows returns nothing.

## Roll back

Nothing was changed: a deleted pod is replaced.

## Escalate

- The auth1 owner: `flow expiry failed` for the same account in every run, or no leader after a restart.
- The database team: a lock held by a session that is not auth1's.

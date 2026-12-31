# SLO burn

Alerts: `Auth1SLOBurnFast`, `Auth1SLOBurnSlow`.

## What it means

Too many requests of one kind fail with a 5xx or are too slow. The target is 99.9% a month. `sli` in the
alert says which:

| `sli` | Requests | Answered within | Impact |
|---|---|---|---|
| `sign_in` | `POST /v1/sessions`, `/otp`, `/otp/verify`, `/mfa` | 500 ms | People cannot sign in, or wait |
| `refresh` | `POST /v1/sessions/refresh` | 300 ms | People signed in are thrown out as their access tokens expire |
| `jwks` | `GET /.well-known/jwks.json` | 200 ms | Services cannot check new tokens |

`Auth1SLOBurnFast` spends 2% of the month's budget in an hour: act now. `Auth1SLOBurnSlow` is a lower rate over
6 hours: act today. A 4xx in time is a good answer, so wrong passwords do not raise it.

With little traffic one failure can raise it. Check the number of requests before anything else.

## Confirm

```promql
auth1:sli_error_ratio:rate1h
```

```promql
auth1:sli_requests:rate1h * 3600
```

Is it errors or slowness? Errors by route and status:

```promql
sum by (http_route, http_response_status_code) (rate(http_server_request_duration_seconds_count{otel_scope_name=~".*/auth1/internal/telemetry", http_response_status_code=~"5.."}[5m]))
```

The slowest 1%, in seconds, by route:

```promql
histogram_quantile(0.99, sum by (http_route, le) (rate(http_server_request_duration_seconds_bucket{otel_scope_name=~".*/auth1/internal/telemetry"}[5m])))
```

If no expression returns anything, no request arrives: check `Auth1Down` and `Auth1PostgresDown`. An
outage of every replica does **not** raise this alert.

## Act

1. **Look at the other alerts first.** One of them is often the cause: [PostgreSQL down](postgres-down.md),
   [Hashing saturated](hashing-saturated.md), [Signing-key rotation](signing-key-rotation.md) for
   `Auth1NoSigningKey`, [SMS budget](sms-budget.md) (its `503` counts here).
2. **Did a deployment start it?**

   ```bash
   kubectl rollout history deployment/auth1
   ```

   If the time fits, go to [Roll back](#roll-back).
3. **Errors:** read their causes. `"msg":"request failed"` has the `error`, and `"msg":"request"` with the
   same `request_id` has the route and status:

   ```bash
   kubectl logs -l app.kubernetes.io/component=server -c auth1 --prefix --since=15m --tail=-1 | grep '"msg":"request failed"'
   ```

   | `error` contains | Cause | Do |
   |---|---|---|
   | `failed to connect`, `SQLSTATE` | The database refuses, or fails a statement | [PostgreSQL down](postgres-down.md) |
   | `UNAVAILABLE` on many routes together, database up | No free connection within `database.acquire_timeout`: slow queries or too few connections | Step 4 |
   | `stored password unusable` beside it | A pepper key is missing | [Pepper rotation](pepper-rotation.md) |
   | Anything else | | Escalate with the line |

4. **Slowness:** find what holds the time.

   - Password hashing, the 99th percentile of the wait and of the hash. A wait above 0.1 s means too few slots: [Hashing saturated](hashing-saturated.md).

     ```promql
     histogram_quantile(0.99, sum by (le) (rate(auth1_hash_queue_seconds_bucket[5m])))
     ```

     ```promql
     histogram_quantile(0.99, sum by (le) (rate(auth1_hash_duration_seconds_bucket[5m])))
     ```

   - The database, the longest open transactions of the service and what they wait for. One open for more than a few seconds is a problem:

     ```sql
     -- role: auth1_app
     SELECT pid, state, wait_event_type, wait_event, now() - xact_start AS open_for, pg_blocking_pids(pid) AS blocked_by
     FROM pg_stat_activity
     WHERE usename = 'auth1_app' AND xact_start IS NOT NULL AND pid <> pg_backend_pid()
     ORDER BY xact_start
     LIMIT 20;
     ```

   - The pods, their CPU against the limit: `kubectl top pods -l app.kubernetes.io/component=server`.

5. **More load than usual:** add replicas. Each opens at most `database.max_conns` + 3 connections, so
   check that PostgreSQL's `max_connections` has room first.

   ```bash
   kubectl scale deployment/auth1 --replicas=4
   ```

## Verify

The alert's window is long: it clears an hour or more after the cause is gone. This follows at once, and
returns nothing or a value near 0:

```promql
sum(rate(http_server_request_duration_seconds_count{otel_scope_name=~".*/auth1/internal/telemetry", http_response_status_code=~"5.."}[5m]))
```

## Roll back

A deployment that started it:

```bash
kubectl rollout undo deployment/auth1 && kubectl rollout status deployment/auth1
```

This puts back the image and the Deployment, **not** the ConfigMap, the Secrets or the database schema.
If the release ran a migration, ask the auth1 owner first whether the version before works with the new
schema. If the release changed the configuration, put that back too and restart.

If you added replicas, take them away when the load is normal.

## Escalate

- The auth1 owner: `Auth1SLOBurnFast` for 30 minutes without a known cause, or before undoing a release with a migration.
- The database team, for long transactions or a slow database.

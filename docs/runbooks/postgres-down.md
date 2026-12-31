# PostgreSQL down

Alert: `Auth1PostgresDown`.

## What it means

A replica has had no answer from PostgreSQL for a minute, so it is not ready and gets no traffic. If every
replica has none, **auth1 is down for its users**: no sign-in, refresh, registration or introspection.
Access tokens already issued work where they are checked offline, for up to `tokens.access_ttl` (15 minutes).

auth1 keeps all its state in PostgreSQL and loses nothing by itself. Codes, messages and events that were
committed go out when it is back.

While it lasts, other gauges keep their last value: the outbox, SMS budget and expiry alerts, and the SLO
alerts, do not see this outage.

## Confirm

```promql
min by (instance) (auth1_dependency_up{dependency="postgres"})
```

All replicas at 0: the database, or the way to it. One of them: that pod's node or network.

```bash
kubectl logs -l app.kubernetes.io/component=server -c auth1 --prefix --since=10m --tail=-1 | grep '"check":"postgres"'
```

`"msg":"readiness check failing"` with `"check":"postgres"` has the cause in `error`.

## Act

**Do not restart auth1.** The replicas come back by themselves within seconds of the database, and a
restart only adds connections to a database that is recovering.

| `error` contains | Cause | Do |
|---|---|---|
| `connection refused`, `hostname resolving error`, `timeout` | The server is down, failing over, or not reachable | The database team; steps 1 to 3 |
| `password authentication failed`, `SQLSTATE 28P01` | The password changed, or the Secret is wrong | Correct the DSN in `auth1-db` and restart |
| `certificate`, `tls` | The server's certificate expired or its name differs | The database team. **Do not turn off the check** in the DSN |
| `too many clients`, `SQLSTATE 53300` | `max_connections` is used up | Step 4 |
| `does not exist`, `SQLSTATE 3D000` | The wrong database, or one just restored | Stop and escalate |

1. Tell the database team, and ask whether a failover or maintenance is running.
2. Try it yourself with [the psql pod](README.md#query-the-database). If psql connects and auth1 does not,
   the fault is in auth1's DSN or its network policy.
3. After a failover, `cannot execute … in a read-only transaction` in the logs means that auth1 reaches a
   standby. The host in the DSN must lead to the primary. After correcting it, or if the name now points
   elsewhere and the replicas do not follow in 2 minutes, restart:

   ```bash
   kubectl rollout restart deployment/auth1
   ```

4. Too many connections: each replica opens at most `database.max_conns` + 3. If a deployment is under way
   or replicas were added, reduce them. If other applications use them up, the database team decides.
5. If data was lost or the server cannot be recovered: [Point-in-time restore](point-in-time-restore.md).
   **A failover to a standby that lags loses the last transactions too:** ask the database team whether
   any were lost, and if so, follow that runbook without its step 4.

On the local stack: `docker compose -f deploy/compose/compose.yaml up --detach postgres`.

## Verify

- `min(auth1_dependency_up{dependency="postgres"})` is 1, up to 15 s after `/readyz` is `ready`.
- A sign-in works.
- The backlog drains: `max by (destination) (auth1_outbox_age_seconds)` falls to near 0 within some minutes. If not, [Outbox backlog](outbox-backlog.md).
- The jobs have a leader again: `"msg":"job leadership acquired"` in the logs of one replica.

`"msg":"outbox listener lost"`, `"msg":"job leader check failed"` and `"msg":"leader connection lost; job locks released"`
during the outage are expected.

## Roll back

If you changed the DSN, put it back at its source and restart. Nothing else was changed.

## Escalate

- The database team: at once.
- The auth1 owner: the database answers psql, and the replicas are still not ready after 5 minutes.

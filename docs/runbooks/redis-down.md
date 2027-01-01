# Redis down

Alert: `Auth1RedisDown`.

## What it means

Redis does not answer, or fails the rate limiter's requests. auth1 uses it for one thing: the windows of
the **per-IP rate limits** (and of the client-credentials token limit). Without it they **fail open**:
auth1 works, and those limits do not apply.

Users notice nothing. The risk is abuse: password guessing across many accounts, mass registration, and
SMS cost. These controls are in PostgreSQL and still work: the delay after failed sign-ins of an
account, the limits on codes, sends to one address and second factors, and the SMS budget.

No data is lost: Redis holds nothing but counters.

## Confirm

```promql
min(auth1_dependency_up{dependency="redis"})
```

```promql
sum(rate(auth1_rate_limiter_errors_total[2m]))
```

- The first is 0: Redis is not reachable from a replica.
- The first is 1 and the second above 0: Redis answers the probe and is slow or fails. Each call gets 100 ms.

```bash
kubectl logs -l app.kubernetes.io/component=server -c auth1 --prefix --since=30m --tail=-1 | grep '"check":"redis"'
```

`"msg":"readiness check failing"` with `"check":"redis"` has the cause in `error`: a name that does not
resolve, a refused connection, a wrong password, or a certificate that expired or names another host
(`certificate`). A timeout is a Redis that is slow or cannot be reached, or one that speaks no TLS when auth1
asks for it (`redis.tls`).

## Act

1. If only some pods are affected, it is the network or the node: tell the platform team.
2. If Redis is down, tell its owner. Do not restart auth1: it reconnects by itself, and a replica is
   ready without Redis.
3. If the address or password changed, correct `redis.address` or the file in `redis.password_file`,
   and restart: `kubectl rollout restart deployment/auth1`. If it is the certificate, tell Redis's owner.
   **Do not set `redis.tls` to `mesh`** to get past it, unless a mesh does encrypt the connection: the
   password would travel in the clear.
4. While it lasts, watch for abuse, every 10 minutes:

   ```promql
   sum by (result) (rate(auth1_sign_ins_total{step="first_factor"}[5m]))
   ```

   ```promql
   sum by (stage) (rate(auth1_registrations_total[5m]))
   ```

   ```promql
   min(auth1_sms_budget_remaining)
   ```

   A jump in `invalid` or `started`, or a budget that melts, means an attack.
5. Under an attack, or if Redis will stay down for hours, limit requests per client address at the
   ingress or the load balancer. For SMS, see [SMS budget](sms-budget.md).

On the local stack: `docker compose -f deploy/compose/compose.yaml up --detach redis`.

## Verify

- `min(auth1_dependency_up{dependency="redis"})` is 1, within 15 s of its return.
- `sum(rate(auth1_rate_limiter_errors_total[2m]))` is 0.
- `/readyz` shows `redis` as `ok`.

The windows start empty, so the limits are lenient for their first minutes (at most an hour).

## Roll back

Remove the limits you added at the ingress once the alert has cleared. Nothing else was changed.

## Escalate

- Redis's owner, at once.
- Security, if step 4 shows an attack.

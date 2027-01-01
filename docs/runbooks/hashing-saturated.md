# Hashing saturated

Alert: `Auth1HashingSaturated`.

## What it means

Checking a password takes much CPU and memory on purpose, so each replica does at most
`passwords.argon2.max_concurrent` (4) at once. A request that finds no slot within
`passwords.argon2.queue_timeout` (2 s) gets `503` with `Retry-After: 1`. That has gone on for 5 minutes.

Some people cannot sign in, register, or change or reset a password. People already signed in are not
affected: a refresh hashes nothing. Either more people sign in than the replicas can take, or somebody
floods the sign-in. An unknown address costs a hash too, by design.

## Confirm

```promql
sum(rate(auth1_hash_rejected_total[2m]))
```

The time for one hash (0.1 to 0.25 s is normal) and the wait for a slot:

```promql
histogram_quantile(0.95, sum by (le) (rate(auth1_hash_duration_seconds_bucket[5m])))
```

```promql
histogram_quantile(0.95, sum by (le) (rate(auth1_hash_queue_seconds_bucket[5m])))
```

Load or attack? The share of `invalid`. A right password is `ok`, or `mfa_required` or `enrolment_required` where a
second step follows:

```promql
sum by (client, result) (rate(auth1_sign_ins_total{step="first_factor"}[5m]))
```

Where the failures come from:

```sql
-- role: auth1_app
SELECT set_masklen(ip, CASE family(ip) WHEN 4 THEN 24 ELSE 48 END)::cidr AS network, client_id,
       count(*) AS failures, count(DISTINCT account_id) AS accounts
FROM auth_audit
WHERE action = 'sign_in.password' AND outcome = 'failure' AND at > now() - interval '15 minutes'
GROUP BY 1, 2
ORDER BY failures DESC
LIMIT 20;
```

## Act

1. **Attack** (mostly `invalid`, one network, or very many failures):
   1. Check that Redis is up. Without it nothing limits the attempts of one address:
      [Redis down](redis-down.md).
   2. Block the networks at the ingress, and turn on its bot protection for `POST /v1/sessions`,
      `/v1/registrations` and `/v1/password-resets` if it has any.
   3. Tell Security.
2. **Load** (mostly right passwords), or while you block an attack: add replicas. Each adds its own slots, needs
   640 MiB and 1 CPU, and opens at most `database.max_conns` + 3 connections, so check that PostgreSQL's
   `max_connections` has room.

   ```bash
   kubectl scale deployment/auth1 --replicas=4 && kubectl rollout status deployment/auth1
   ```

3. **One hash takes much longer than 0.25 s:** the CPU is short, not the slots.
   `kubectl top pods -l app.kubernetes.io/component=server` shows it against the limit. Raise the CPU limit,
   or move the pods from a busy node.
4. More slots for each replica, if replicas cannot be added: raise `passwords.argon2.max_concurrent` **and
   the memory limits together**, in one release: `GOMEMLIMIT` is 256 MiB + slots × `passwords.argon2.memory`,
   and the container's request and limit are `GOMEMLIMIT` + `passwords.argon2.memory` + 64 MiB. Slots
   without memory get the pod killed; slots above the CPU's number of cores only make each hash slower.

**Do not lower `passwords.argon2.memory` or `passwords.argon2.iterations`** to get through an incident: every
password that is then set or used is stored more weakly.

## Verify

- `sum(rate(auth1_hash_rejected_total[2m]))` is 0, and the alert clears.
- The wait for a slot is below 0.1 s, and right passwords (`ok`, `mfa_required`) are at their usual rate.

## Roll back

Scale back to the usual number when the load is normal, and remove the ingress rules when Security agrees.
If you changed slots and memory, put both back together.

## Escalate

- Security: an attack.
- The auth1 owner: it lasts more than 30 minutes with replicas added, or the usual load now needs more slots.

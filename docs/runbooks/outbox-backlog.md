# Outbox backlog or parked rows

Alerts: `Auth1DeliveryOutboxAge`, `Auth1EventOutboxAge`, `Auth1OutboxParked`.

## What it means

auth1 writes every message (codes, links, notices) and every event to the table `outbox` in the same
transaction as the change, and a relay on each replica sends them. Nothing is lost while a row waits.
**A message does not wait for ever:** after `outbox.max_attempts` (20) failures, about an hour, it is parked.

| Alert | Meaning | Impact |
|---|---|---|
| `Auth1DeliveryOutboxAge` | A message has waited more than 30 s | **People wait for a code or link** and cannot register, sign in by code or reset a password. A code that expires before it is sent is dropped |
| `Auth1EventOutboxAge` | An event has waited more than 5 minutes | Other services act on old account data. Users of auth1 notice nothing |
| `Auth1OutboxParked` | auth1 gave a row up and waits for you | That message is not sent. A parked **event also holds back every later event of the same account** |

## Confirm

1. Which destination, and how long:

   ```promql
   max by (destination) (auth1_outbox_age_seconds)
   ```

   ```promql
   max by (destination) (auth1_outbox_parked)
   ```

   These keep their last value while PostgreSQL is down: if `Auth1PostgresDown` fires too, start with
   [PostgreSQL down](postgres-down.md).

2. What waits, and why:

   ```sql
   -- role: auth1_app
   SELECT destination, type, parked_at IS NOT NULL AS parked, last_error,
          count(*), min(created_at) AS oldest, max(attempts) AS attempts
   FROM outbox
   WHERE published_at IS NULL
   GROUP BY 1, 2, 3, 4
   ORDER BY oldest
   LIMIT 50;
   ```

3. What the replicas say:

   ```bash
   kubectl logs -l app.kubernetes.io/component=server -c auth1 --prefix --since=15m --tail=-1 | grep -E 'broker|parked|claim (deliveries|events)|outbox listener lost'
   ```

## Act

### Messages wait (`Auth1DeliveryOutboxAge`)

Go by `last_error`:

| `last_error` | Cause | Do |
|---|---|---|
| `notification: service answered 5…`, `notification: timed out`, `notification: dns lookup failed`, another network failure | The notification service is down or not reachable at `delivery.notification.request_url` | Tell its owner. auth1 retries by itself, at first after 1 s and later every 5 minutes, for **about an hour**; then see below |
| `notification: service answered 429` | It is overloaded | The same |
| `smtp: …`, `sms: …` (the `direct` adapter) | The mail server or SMS gateway is down, busy or not reachable | Tell its owner; check its address and certificate. Refused credentials do not wait: they [park](#rows-are-parked-auth1outboxparked) |
| Empty, with few or no `attempts` | The relay does not run or does not keep up | Look for `"msg":"claim deliveries"` in the logs, which names the database's error. Then restart: `kubectl rollout restart deployment/auth1` |

When the service is back, waiting rows go out at their next retry, about 5 minutes later at most. You cannot
speed that up, and need not: codes that have expired by then are dropped, and people ask for a new one.

**If it was away for about an hour or more,** the older messages are parked and **do not go out by
themselves**, and this alert clears although they were not sent. Among them can be invitations, links and
security notices that are still good. [List them and retry each](#rows-are-parked-auth1outboxparked).

### Events wait (`Auth1EventOutboxAge`)

1. Is the broker reachable?

   ```promql
   min(auth1_dependency_up{dependency="broker"})
   ```

   It is 0, and the logs have `"msg":"connect to the broker"` or `"msg":"lost the broker"`: tell the
   broker's owner. The replicas reconnect by themselves within 30 s of its return, and the events go
   out in order. An outage never parks an event.
2. `"msg":"the broker blocks publishing"` means that the broker is short of memory or disk. The same
   applies.
3. No series at all, and `"msg":"amqp.url_file is empty: the event relay is off, and events wait in the outbox"`:
   the Secret `auth1-amqp` has no URL. Set it and restart. This can only happen in `development`.
4. The broker is up, and events still wait: a parked event may hold them back. Go on below.

### Rows are parked (`Auth1OutboxParked`)

1. List them:

   ```bash
   kubectl exec deployment/auth1 -c auth1 -- /auth1 outbox list --parked --config /config/config.yaml --actor "$OPERATOR"
   ```

2. **Correct the cause first**, or the row parks again.

   | `LAST ERROR` | Cause | Do |
   |---|---|---|
   | `parked: attempts exhausted: …` | It failed `outbox.max_attempts` times (20) for the reason that follows | Correct that, then retry |
   | `notification: service answered 4…` | The notification service refuses the request: an unknown message type, or auth1's identity | Ask its owner which. Then retry |
   | `direct: no template`, `direct: template failed`, `direct: no transport for the channel` | The `direct` adapter's templates or transports | Correct `delivery.direct`, restart, then retry |
   | `smtp: … refused (5…)` | The mail server refuses for good. `auth`: the user name or password; `mail`: the sender; `rcpt`: that recipient | For `auth` and `mail`, correct `delivery.direct` or its password file, restart, then retry. For `rcpt`, a retry fails too, unless the server's owner changes something |
   | `sms: gateway answered 4…` | The SMS gateway refuses: usually the token (401, 403), else the sender or the number | Correct `delivery.direct` or its token file, restart, then retry |
   | Another text on a message | See the text | Correct what it names, or escalate to the auth1 owner with the row's id and type |
   | Another text on an event | The broker refuses it, or the event cannot be published | Escalate to the auth1 owner, with the row's id and type |

3. Send a row again, one command for each:

   ```bash
   kubectl exec deployment/auth1 -c auth1 -- /auth1 outbox retry <row id> --config /config/config.yaml --actor "$OPERATOR"
   ```

   A message whose code or link has expired meanwhile is dropped, not sent. That is right: the person
   has asked for another, or can.
4. **Irreversible.** Give a row up, only when it can never be sent:

   ```bash
   kubectl exec deployment/auth1 -c auth1 -- /auth1 outbox skip <row id> --config /config/config.yaml --actor "$OPERATOR"
   ```

   A skipped message is never sent. Skipping an **event** releases the account's later events, but the
   consumers never learn of this one: they must read that account again from the directory API. Tell
   their owners the account id and the event type before you skip it.

## Verify

- `max by (destination) (auth1_outbox_age_seconds)` is near 0, and `max by (destination) (auth1_outbox_parked)` is 0. Both are read every 15 s.
- Messages go out: a fresh registration or password reset arrives.
- The query of [Confirm](#confirm) returns no old row.

## Roll back

A retry can be repeated. A skip cannot be undone. If you changed the configuration for the cause, put
it back and restart.

## Escalate

- The notification service's owner or the broker's owner, as soon as the cause is on their side.
- The auth1 owner, if rows wait while both are up, if an event is parked, or before you skip any event.

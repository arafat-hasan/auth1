# TDD-06 — Events and message delivery

| Field | Contents |
|---|---|
| Status | Draft |
| Version | 0.7 |
| Date | 2027-01-01 |
| SDD | [design.md](../design.md) 0.32: D-15, D-16, I-7, I-8, I-15 |
| Owner | Arafat Hasan |

The outbox, the relay, the CloudEvents mapping, the delivery port and its adapters, the resolver
hook, and security notices.

## 1. The outbox

One table, two destinations (TDD-01 §4):

| Destination | Written by | Relayed to | Order |
|---|---|---|---|
| `event` | Every use case that changes an account | AMQP topic exchange | Per account, by `account_version` |
| `delivery` | Every send of a challenge or a notice | The delivery adapter | None |

Rows are written only through the unit of work, in the use case's transaction (I-7). The `body` of
an event row is the CloudEvent's `data`. The `body` of a delivery row is the delivery request (§5).

## 2. Versions and event order

Inside a use case's transaction, with the account row locked (TDD-01 §4.2):

1. Read `v = accounts.version`.
2. Give the i-th event of this transaction `account_version = v + i` (i from 1).
3. At the end: `UPDATE accounts SET version = v + max(1, n)`, where `n` is the number of events.

Versions are **monotonic, not contiguous**: a change with no event (a TOTP replacement) still moves
the version. Step 3 runs for every account the transaction locked, so a committed lock with no
change (an idempotent no-op) moves it too (TDD-01 §4.2). Consumers must accept gaps and use the
version only to order and to discard stale data.

## 3. The relay

Every replica runs the relay. Each loop claims rows, publishes them and records the outcome.

### 3.1 Events

```sql
SELECT o.*
FROM outbox o
WHERE o.destination = 'event'
  AND o.published_at IS NULL AND o.parked_at IS NULL
  AND o.next_attempt_at <= now()
  AND NOT EXISTS (
      SELECT 1 FROM outbox p
      WHERE p.destination = 'event' AND p.subject = o.subject
        AND p.published_at IS NULL AND p.account_version < o.account_version)
ORDER BY o.created_at
LIMIT $1
FOR UPDATE SKIP LOCKED;
```

A row is claimable only if no earlier unpublished event of its account exists, **including a parked
one** (I-8). Two replicas never publish one account's events out of order: the earlier row is
either leased to the other replica, which makes the later row unclaimable, or already published.

As for deliveries (§3.2), the claim is a lease and no transaction is open during the publish (SDD
§6.3):
- **Claim**, in one short transaction: the query above, then `attempts = attempts + 1` and
  `next_attempt_at = now() + lease` on the claimed rows, and commit. A leased row is still
  unpublished, so the later rows of its account stay unclaimable until it is published.
- **Publish** outside any transaction, with publisher confirms (timeout `outbox.publish_timeout`,
  5 s *(cfg)*).
- **Record** the outcome in a second short transaction, only if `attempts` and `next_attempt_at`
  are still the values the claim set (an operator's retry resets `attempts`, so the lease's end
  keeps a stale claim from matching a later one):
  1. **On confirm:** set `published_at`.
  2. **On a nack:** `next_attempt_at = now() + backoff(attempts)`, and `last_error`.
     - The backoff is exponential with ±20% jitter, from 1 s to 5 min.
     - At `outbox.max_attempts` (20 *(cfg)*), set `parked_at` and alert.
  3. **On an outage** (below): as on a nack, but `attempts - 1`, giving the claim's attempt back.
  4. **On an event that cannot be published** (a type outside the catalogue, data the broker
     cannot take): set `parked_at` at once.

A relay that dies after the broker confirmed, before it recorded the outcome, leaves the row
leased; when the lease ends another replica publishes it again with the same `id` (at least once,
SDD R-2).

**Broker down.** While the publisher is not connected to the broker, or the broker blocks it
(`connection.blocked`, under a resource alarm), the relay claims no event: events wait in the outbox
and go out in order when the broker is back (SDD §13). A publish that loses the connection, gets no
confirm in time, or whose send the broker stops reading is the same outage. `publish_timeout` bounds
the send as well as the confirm: a send still blocked when it passes closes the connection, and the
publisher reconnects. An outage gives its attempt back (Record, step 3), so it never counts toward
`max_attempts` and never parks an event.

**Operator commands:**
- `auth1 outbox list --parked`
- `auth1 outbox retry <id>`: clears `parked_at` and resets `attempts`.
- `auth1 outbox skip <id>`: marks the row published with `last_error = 'skipped by operator'`, and audits.

### 3.2 Deliveries

The claim is `destination = 'delivery' AND published_at IS NULL AND parked_at IS NULL AND
next_attempt_at <= now()`, ordered by `next_attempt_at`, with `FOR UPDATE SKIP LOCKED`.

Deliveries need no order, so the claim is a lease and no transaction is open during the send
(SDD §6.3):
- **Claim**, in one short transaction: drop what can no longer work (step 1), then set
  `attempts = attempts + 1` and `next_attempt_at = now() + lease` on the rest, and commit. No other
  replica claims a leased row until the lease ends.
- **Send** outside any transaction (step 2).
- **Record** the outcome (step 3) in a second short transaction, only if `attempts` and
  `next_attempt_at` are still the values the claim set, as for events. A relay that dies mid-send leaves the row leased; when the lease ends another
  replica sends it again with the same `request_id`, the idempotency key. Delivery is at least once.

1. **Drop what can no longer work.** For a secret-bearing row (its `request_id` names a challenge), if the challenge is not open (closed, expired, out of attempts, or purged; as in §6 rule 2), mark it published with `last_error = 'dropped: challenge closed'` and do not send. A notice is dropped after 24 h.
2. **Hand the row to the adapter** (§8).
3. **By outcome:**
   - 2xx, or a duplicate: published.
   - A 4xx other than 408 or 429: parked, and alert. The request is wrong; retrying will not help.
   - Anything else: backoff as for events, capped at the challenge's expiry; parked at `outbox.max_attempts`, as for events.

### 3.3 Latency

`outbox.poll_interval` is 200 ms. *(guideline)* Also `pg_notify('auth1_outbox', destination)` in the
writing transaction, with the relay `LISTEN`ing, so a committed OTP is picked up at once. The poll
remains as the safety net.

## 4. CloudEvents

**Mode:** structured JSON, `content_type = application/cloudevents+json`.

**AMQP:**
- `message_id` = the event id;
- persistent delivery mode;
- routing key = `type`;
- the exchange is `events.exchange` (topic, durable). auth1 declares it (topic, durable, not
  auto-delete) when it connects; an existing exchange of another kind or durability fails the
  connection, naming the exchange.

| Attribute | Value |
|---|---|
| `specversion` | `1.0` |
| `id` | The outbox row's UUIDv7. Consumers deduplicate on it |
| `source` | `events.source` (default `/auth1`) |
| `type` | Below |
| `subject` | The account id |
| `time` | The writing transaction's time (the row's `created_at`), RFC 3339 UTC |
| `datacontenttype` | `application/json` |
| `dataversion` | Extension. Integer version of `data`'s schema, from 1 |
| `accountversion` | Extension. The row's `account_version` |
| `traceparent`, `tracestate` | Extension (distributed tracing) |

Every `data` carries `account_id` and `actor`: `{kind: account|service|operator|system, id,
on_behalf_of}`.

| Type | `data` (besides `account_id`, `actor`) |
|---|---|
| `account.registered` | `client_id` (or `invitation`), `roles`, `locale` |
| `account.identifier_verified` | `identifier_id`, `identifier_type` |
| `account.identifier_changed` | `identifier_type`, `identifier_id`, `previous_identifier_id` (absent when the account had none of the type). The actor is the service that started it, for a support change |
| `account.profile_updated` | `changed`: list of `display_name`, `locale` |
| `account.password_changed` | — |
| `account.password_reset` | `second_factor` (`totp`, `recovery_code`, `sms`, `none`) |
| `account.mfa_enrolled` | `via` (`self_service`, `sign_in`) |
| `account.mfa_removed` | — |
| `account.mfa_reset` | — |
| `account.status_changed` | `status`, `previous_status`, `reason_code`, `until`, `sessions_revoked` |
| `account.roles_changed` | `roles`, `previous_roles`, `added`, `removed` |
| `account.sessions_revoked` | `reason`, `count` |
| `account.registration_expired` | `client_id` (or `invitation`) |
| `account.deleted` | — |

`account.sessions_revoked` reports revocations of every session at once (a service, a status
change, a role removal, an operator), not sign-outs. `account.mfa_removed`, `account.mfa_reset` and
`account.deleted` imply their own revocations and are not followed by it.

**No identifier value, display name or secret appears in any event** (SDD T-9). The schemas and
examples are in `api/asyncapi.yaml`, which is the final word.

The schemas let a `data` have fields that they do not name, because a later version may add some (SDD D-15).
`internal/testing/eventtest` closes them before it checks what auth1 publishes, so a field that is missing
from the contract, or a value that must not be there, fails the tests.

## 5. Delivery requests

```json
{
  "request_id": "0192…:2",
  "type": "auth.phone_verification_code",
  "channel": "sms",
  "locale": "en",
  "recipient": "auth1:identifier:0192…",
  "variables": { "code": "auth1:secret:0192…" },
  "deadline": "2026-10-26T10:05:00Z",
  "traceparent": "00-…",
  "resolver": "auth1"
}
```

| Reference | Resolves to |
|---|---|
| `auth1:identifier:<identifier id>` | The identifier's value |
| `auth1:challenge-target:<challenge id>` | The challenge's `target_value` (an address under change) |
| `auth1:secret:<challenge id>` | The OTP |
| `auth1:link:<challenge id>` | The full URL: `link_base_url` + the purpose's path + `#token=<token>` |
| `auth1:display-name:<account id>` | The account's display name |

- **`request_id`** is `<challenge id>:<send number>` for a challenge, and `<outbox id>` for a notice.
  It is unique among delivery rows (the index `outbox_delivery_request`, TDD-01 §4), which is how
  the resolver finds the row.
- **Links.** The base is the `link_base_url` of the flow's client, and the path is the purpose's:
  `/verify` for `verify_identifier`, `resume`, `email_change_old` and `email_change_new` (the
  page posts the token to `POST /v1/verification-links/confirm`), `/reset` for `reset_link`, and
  `/invitation` for `invitation` (`POST /v1/invitations/accept`). A purpose not listed has no
  link, and a link reference to it is omitted.
- **`deadline`** is the challenge's expiry, so the notification service can drop late messages itself.
- **Plain variables** (for notices) are non-secret values only, for example `remaining_codes`, `client_id`, `occurred_at`. Personal values, such as a display name, are references: an outbox row is kept 7 days.
- **`traceparent`** is added by the outbox from the writer's trace. **`resolver`** is not stored in
  the outbox row: the `notification` adapter adds it when it sends the request.

## 6. The resolver hook

`POST /v1/hooks/delivery/resolve` (`delivery:resolve`), body `{request_id, type, references[]}`
(1 to 10 references), answer `{values: {<reference>: <value>}}`, headers `Cache-Control:
no-store`. A `type` other than the row's means the request is not the one auth1 sent: every
reference is omitted.

Rules, checked for each reference:

1. **The request was really sent.** The `request_id` must name a delivery outbox row (kept 7 days after it is published, `retention.published_outbox`, which start-up keeps above every message's life: TDD-08 §3.1), and the reference must appear in that row's body. auth1 resolves only what it asked to send. Possessing a challenge id is not enough (I-20).
2. **Secrets and challenge targets:** the challenge is open (`closed_at` null, `expires_at` in the future, `attempts < max_attempts`).
3. **Identifiers:** current; or, for a notice row, retired less than `delivery.retired_address_window` ago (7 days).
4. **Display names:** the account exists and is not `deleted`. The value is the current display name, read when resolved, not the one at the time of the request.
5. **Anything else** is omitted from `values`, which means "do not send".

Resolving reads only. It changes no counter or row (I-15), so a retry by the notification service
is harmless. Each call is audited (action `delivery.resolve`; request id, number resolved, number
omitted; outcome `failure` when nothing resolved) and counted in `auth1_resolver_requests_total`
with `result` `ok` (every reference resolved), `partial` (some) or `denied` (none). Values are
never logged.

The in-process resolution of the `capture` and `direct` adapters (§8) applies the same rules to
the row being sent, without the `type` check, the audit or the count: the relay records the
send's outcome.

## 7. Message types

| Purpose | Default type | Channel | Variables | Secret |
|---|---|---|---|---|
| Phone verification | `auth.phone_verification_code` | SMS | `code` | Yes |
| Email verification | `auth.email_verification_link` | Email | `link` | Yes |
| Email verification by code (`verify: email_code`) | `auth.email_verification_code` | Email | `code` | Yes |
| Resume | `auth.registration_resume` | the identifier's | `code` or `link` | Yes |
| Sign-in code | `auth.sign_in_code` | SMS or email | `code` | Yes |
| Reset link | `auth.password_reset_link` | Email | `link` | Yes |
| Reset step-up (accounts without TOTP, `recovery.sms_step_up`) | `auth.password_reset_code` | SMS | `code` | Yes |
| Email change, old address | `auth.email_change_confirm_old` | Email | `link` | Yes |
| Email change, new address | `auth.email_change_confirm_new` | Email | `link` | Yes |
| Phone change | `auth.phone_change_code` | SMS | `code` | Yes |
| Invitation | `auth.invitation_link` | Email | `link`, `display_name` (`auth1:display-name:`) | Yes |
| Notice: password changed / reset | `auth.notice_password_changed` | Email | `occurred_at`, `how` | No |
| Notice: email change requested | `auth.notice_email_change_requested` | Email (old address); for a support change, every verified identifier, by its own channel | `occurred_at` | No |
| Notice: identifier changed | `auth.notice_identifier_changed` | Email (an email change: the old address, and none when an email was added; a phone change: the account's email, or the old phone by SMS when the deployment has no email type, and none when that adds a phone); for a support change, the old address and every other verified identifier, by its own channel | `type`, `occurred_at` | No |
| Notice: MFA enrolled / replaced / removed / reset | `auth.notice_mfa_changed` | Email | `change`, `occurred_at` | No |
| Notice: recovery codes regenerated / one used | `auth.notice_recovery_codes` | Email | `change` (`used`, `regenerated`), `remaining_codes` | No |
| Notice: sessions revoked | `auth.notice_sessions_revoked` | Email | `reason`, `occurred_at` | No |
| Notice: new sign-in *(off by default)* | `auth.notice_new_sign_in` | Email | `client_id`, `user_agent`, `occurred_at` | No |

`display_name` is not invitation-only: a notice may carry it later, through the same reference.

Type names are configuration (`delivery.types`, keyed by purpose: the default type without
`auth.`, for example `password_reset_link`). Notices go to the account's current verified email.
When the deployment has no email identifier type, they go to the account's first verified
identifier by type name, by that type's channel. The two notices of a support-started email change
(TDD-02 §7.2) are the exception: they go to every verified identifier the account had before the change, so a deployment with a phone
type needs their SMS templates and an SMS gateway, also when `calling_codes` no longer allows a new
phone: accounts keep the phones they verified (a missing gateway is a start-up warning). A notice to an identifier retired less than
`delivery.retired_address_window` ago (the old address after a change) is still sent. A notice by SMS
counts in the SMS budget, and is skipped once that is spent (TDD-07 §6).

## 8. Adapters

### 8.1 `notification`

For each row the relay hands it, the adapter `POST`s the request to `delivery.notification.request_url` over the mesh, with the
request id as the idempotency key (`Idempotency-Key` header). The notification service later calls
the resolver (§6).

- **Request:** the stored request (§5) with `resolver: "auth1"` added, references only; the adapter never resolves a reference. Headers `Content-Type: application/json`, `Idempotency-Key: <request_id>`, `User-Agent: auth1/<version>`, and `traceparent` when the row has one that is a valid header value (the body carries it either way).
- **Authentication** is the mesh's workload identity (the contract's `workload` scheme): no token. The URL may be http, as to a local sidecar that adds mTLS, in every environment.
- Redirects are not followed, and the response body is read, up to a small limit, and discarded.
- The send is bounded by the relay's context and by a fixed client timeout, so a service that hangs is a retry, never a stuck sender. No configuration key.
- **Outcomes** (§3.2):
  - A 2xx is sent. A request sent again after a lost lease carries the same body; auth1 expects the service to answer it as a duplicate with a 2xx (part of the proposal below).
  - 408, 429, a 5xx, a network or TLS failure, or a send the context or the timeout ends, is retry. So is a 2xx whose body is cut off, since the service may not have kept the request. `Retry-After` is not read: the relay owns backoff.
  - Any other status is parked: a redirect, and every other 4xx, including `409`, a different request under the same id (the contract's answer). A body cut off after such a status changes nothing.
  - A request id that cannot be a header value is parked without sending.
- Each outcome's reason is a fixed string, holding at most the status code or the failure's class (DNS, connection refused or reset, TLS certificate, TLS); never the response, a header value, the host or the URL. The adapter and its options print the URL as its scheme and host alone.
- This is auth1's proposal for the notification service's request API (SDD O-1).

### 8.2 `direct`

- **Resolution.** The relay resolves the references itself, in process, under the same rules as §6, just before sending. A reference left unresolved drops the message, as in §3.2 step 1.
- **Templates:**
  - `templates_dir/<type>/<locale>/` holds `subject.txt`, `body.txt` and `body.html` for email, and `sms.txt` for SMS. All of a channel's files are required.
  - They are rendered with `text/template`, `html/template` for `body.html`, and a missing key is an error.
  - A template sees the request's variables by name, resolved: `{{.code}}`, `{{.link}}`.
  - A locale with no template for the channel falls back to `locales.default`. A rendered subject must be one line; the final line breaks of a subject and of an SMS (an editor's, at the end of the file) are dropped.
  - The directory is read once at start-up: a locale directory with a file missing, or a template that does not parse, refuses start-up. A configured message type with no template in `locales.default` is a warning (printed by `config check` too), and its sends are parked.
- **Email:**
  - SMTP over TLS 1.2 or later, with the certificate checked for `smtp.host`: STARTTLS on any port but 465, and implicit TLS on 465.
  - A server that does not offer STARTTLS is sent nothing: no `MAIL FROM`.
  - Authentication (`AUTH PLAIN`) uses `smtp.username` and the mounted `password_file`, only over TLS.
  - The message is `multipart/alternative` (text, then HTML), with a Q-encoded subject and `Message-ID: <request_id@from domain>` (any character of the request id but a letter, a digit, `-` or `.` written as `.`), so a re-send after a lost lease carries the same id. An address or header holding CR or LF is refused.
- **SMS:** a generic HTTP provider. Provider-specific shapes need their own small adapter.
  - `POST` to `sms.url` with the JSON body `{to, text, sender}`, `Content-Type: application/json`, `Authorization: Bearer <token>` (from the mounted `token_file`) and `Idempotency-Key: <request_id>`.
  - Redirects are not followed, and the response body is ignored.
- **Outcomes** (§3.2):
  - SMTP: a reply below 400 is sent; a 4xx reply or a network or TLS failure is retry; a 5xx reply, or no STARTTLS, is parked.
  - HTTP: a 2xx is sent; 408, 429, a 5xx or a network failure is retry; any other status, a redirect included, is parked.
  - No template for the type in either locale, a template that fails to render, an unknown channel, or no transport for the channel, is parked.
  - The context bounds the dial, the TLS handshake and every command or request; a send it ends is a retry.
- Neither the rendered message, the resolved values, nor the server's reply text is logged or kept in `last_error`: each outcome's reason is a fixed string. The SMTP password and the SMS token never print: the transports and their options format and log without them, and the SMS URL as its scheme and host alone.

### 8.3 `capture`

- Keeps the last 1000 messages in memory, values resolved, readable at `GET /dev/messages?to=<value>`.
  The route is not part of the API contract and sits at the root, beside `/livez`, not under
  `http.base_path`. Without `to` it answers `422 VALIDATION_FAILED`.
- Allowed only when `app.environment` is `development`. Start-up refuses it elsewhere (SDD T-17).
- End-to-end tests use it, or a fake notification service that calls the resolver.

## 9. Implementation guidelines *(guideline)*

- `OutboxWriter` (inside the unit of work): `Event(type, accountID, data)` and `Delivery(request)`. The use case never builds CloudEvents itself.
- `MessageDelivery` port: `Send(ctx, row) Outcome`. The relay owns retries, so adapters stay stateless.
- One relay goroutine pool per destination, so a slow broker never delays OTPs.
- The relay `LISTEN`s on a dedicated connection outside the pool, and reconnects with backoff; after a reconnect it claims at once, since notifications in the gap are lost.

## 10. To be detailed

- The exact `DeliveryRequest` JSON schema, aligned with the notification service (SDD O-1).
- Dead-lettering on the broker side (the product's concern).

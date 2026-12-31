# TDD-07 — Abuse protection

| Field | Contents |
|---|---|
| Status | Draft |
| Version | 0.3 |
| Date | 2026-12-29 |
| SDD | [design.md](../design.md) 0.22: D-7, D-17, I-21, §12 |
| Owner | Arafat Hasan |

Rate limits, the client IP, sign-in throttling with device cookies, second-factor failure limits,
send limits and budgets, and overload behaviour.

## 1. Client IP

- `http.trusted_proxies` lists CIDRs: the product's edge and load balancers, and the mesh's sidecar when it hands auth1 the edge's requests (`service_auth.mesh.trusted_sidecar_cidrs`). Were the sidecar left out, every user would have its address and share one window.
- **The client IP** is the right-most address in `X-Forwarded-For` that is not trusted, after appending the TCP peer address. If every hop is trusted, it is the left-most. With no trusted proxies, it is the TCP peer.
- **Parsing.** Entries are split on commas across every `X-Forwarded-For` header, in order. An entry may carry a port (`192.0.2.1:443`, `[2001:db8::1]:443`); zones are dropped and IPv4-mapped IPv6 addresses are read as IPv4. An entry that is not an address ends the walk: the client is the trusted hop to its right.
- **Limit key:** IPv4 addresses are used whole; IPv6 addresses by their /64 prefix.
- The audit records the full address (cleared after 90 days, TDD-01 §5).

## 2. Limits

| # | Control | Key | Store | Default *(cfg)* | Answer | On store failure |
|---|---|---|---|---|---|---|
| L-1 | Global: every public API request (not service operations, probes or development routes) | IP | Redis | 600 / 1 min | `RATE_LIMITED` | Fail open, alert |
| L-2 | Sign-in attempts, requests for a sign-in code (TDD-02 §5.2), and reauthentications (TDD-03 §5.1) | IP | Redis | 30 / 5 min | `RATE_LIMITED` | Fail open, alert |
| L-3 | Failed sign-ins | Account × device bucket (§4) | PostgreSQL | From the 5th failure, a delay doubling from 1 s to 15 min; reset on success | `SIGN_IN_DELAYED` | — |
| L-4 | Registrations | IP | Redis | 5 / 1 h | `RATE_LIMITED` | Fail open, alert |
| L-5 | Reset requests | IP | Redis | 10 / 1 h | 202 (silently not sent) | Fail open, alert |
| L-6 | Reset requests | Account | PostgreSQL (open and recent flows) | 3 / 1 h | 202 (silently not sent) | — |
| L-7 | Sends | Target value (blind index) | PostgreSQL (`challenges`) | 1 / 60 s; 5 / 1 h | `RESEND_TOO_SOON`, `RATE_LIMITED`; 202 where the endpoint always answers 202 | — |
| L-8 | Sends | IP | Redis | 20 / 1 h | as L-7; `RATE_LIMITED` for a sign-in code, checked before any lookup | Fail open, alert |
| L-9 | OTP attempts | Challenge | PostgreSQL | 3, then closed; 15-minute cooldown on new sends to that value | `CHALLENGE_CLOSED`; `CODE_INVALID` for a resume or sign-in code | — |
| L-10 | Second-factor attempts | Flow | PostgreSQL | 5, then closed | `CHALLENGE_CLOSED` | — |
| L-11 | Second-factor failures | Account | PostgreSQL (`accounts.factor_failures`) | 10 / 1 h, across TOTP, recovery codes and the OTPs TDD-02 §2.2 step 4 names | `RATE_LIMITED` | — |
| L-12 | Verification attempts (codes and links), counted before verifying | IP | Redis | 30 / 1 h, across accounts | `RATE_LIMITED` | Fail open, alert |
| L-13 | SMS budget | Deployment | PostgreSQL (counter row per hour) | `sms_budget_per_hour` (no default: required when an SMS method is configured) | SMS sends refused, `UNAVAILABLE`; notices skipped (§6) | — |
| L-14 | Resume requests | IP | Redis | 10 / 1 h | 202 (silently not sent) | Fail open, alert |
| L-15 | Token endpoint | Client id | Redis | 60 / 1 min | `429` with `Retry-After` and the OAuth error `invalid_client` | Fail open, alert |

L-12 covers a reauthentication that carries a second factor, besides L-2.

L-15 counts an assertion once it has verified (TDD-05 §2 step 7), before a token is signed or a
`jti` recorded. A client id is not a secret: counting an assertion that does not verify would let a
stranger use up a client's window. L-1 bounds those.

L-12 counts every attempt, not only failures: the limiter's one operation (`Hit`) counts as it
checks, and counting only failures would let a correct guess through after the limit.

Order of checks: per-IP limits first (cheap), then bot defence (§9) and whether the SMS budget is
spent (§6), then the per-account and per-value limits, then any hashing. **Nothing hashes a password before L-1 and L-2 pass.**

## 3. Second-factor failures (L-11)

`accounts.factor_failures` and `factor_failures_since` form a fixed window of
`rate_limits.factor_failures.window` (1 h by default; `$2` below):

```sql
UPDATE accounts
SET factor_failures = CASE WHEN factor_failures_since IS NULL OR factor_failures_since <= now() - $2
                           THEN 1 ELSE factor_failures + 1 END,
    factor_failures_since = CASE WHEN factor_failures_since IS NULL OR factor_failures_since <= now() - $2
                           THEN now() ELSE factor_failures_since END
WHERE id = $1
RETURNING factor_failures;
```

The window covers `[factor_failures_since, factor_failures_since + window)`. Before any
verification, a count at `rate_limits.factor_failures.limit` within the window refuses the
request. A correct code does not reset it. This counter is not the account's `version`; it does
not emit events.

A wrong second-factor code is counted after the verifying transaction has rolled back, in a
transaction of its own that takes no account lock (`SELECT … FOR UPDATE`): the statement above,
then, for a flow, its attempt (L-10: `attempts + 1`, closing the flow with reason `attempts` and
erasing its secrets in the same statement at `mfa.attempts_per_flow`). The `UPDATE` takes the
account row's lock before the flow's, so the lock order holds (TDD-01 §4.2), and no `version`
moves.

## 4. Sign-in throttling and device cookies (L-3)

**The device cookie.**
- **Name:** `__Host-auth1_dev`, `Path=/; Secure; HttpOnly; SameSite=Strict`, 1 year.
- **Value:** `base64url(device_id ‖ issued_at ‖ HMAC-SHA256(device_key, device_id ‖ issued_at))`.
- **Set** on every completed sign-in that does not already present a valid one. The `device_id` is a new UUIDv7, recorded on the session.

**Buckets.** On a sign-in attempt for account A:
- With a valid device cookie whose `device_id` appears on one of A's sessions (live, or ended within 90 days, or within `retention.revoked_sessions` when that is shorter, since the purge then removes the session), the bucket is `device:<device_id>`.
- Otherwise the bucket is `untrusted`.

Failures increment only that bucket's row in `sign_in_throttles`. The delay applies only to that
bucket. So an attacker hammering A from anywhere fills `untrusted`, while A's own browser keeps
signing in through its device bucket.

**Native clients** (`refresh_transport: body`) get no device cookie, any cookie they send is ignored, and they always use `untrusted`. *(to be detailed: a device token in
the body for native clients)*

**Reauthentication** (TDD-03 §5.1) uses the same buckets, but takes the device from the caller's session rather than from the cookie: `device:<device_id>` when the session has one, else `untrusted` (a native client's). So, on a session with a device, failed sign-ins from elsewhere do not keep the owner from changing the password. A native client's session shares `untrusted` with them, and can be delayed.

**A code sign-in** (TDD-02 §5.2) reads the cookie for its session's device alone: it neither waits for a bucket's delay nor resets one.

**A success** resets the bucket used. A password reset resets all of A's buckets.

**Concurrent attempts.** The delay is read before the password is verified and set after it (TDD-02 §5.1 steps 3–5), so attempts that arrive together as a delay ends are each verified and counted. This is accepted: L-2 bounds them per IP, the Argon2id slots per replica, and each counted failure doubles the next delay.

## 5. Send limits per value (L-7)

Before a send, in the transaction, with the account locked, take a transaction-scoped lock on the
value, then count:

```sql
SELECT pg_advisory_xact_lock(hashtextextended(encode($1, 'hex'), 0));

SELECT count(*) FILTER (WHERE sent_at > now() - interval '60 seconds') AS last_minute,
       count(*) AS last_hour
FROM challenge_sends
WHERE target_bidx = $1 AND sent_at > now() - interval '1 hour';
```

The query covers every send to that value, whatever account, flow or challenge it was for (I-21).
`challenge_sends` holds one row per send (TDD-01 §4), written in the statement that counts the send
on the challenge, so each window counts exactly the sends made within it. Counting on `challenges`
cannot: `sends` and `last_sent_at` do not say when the earlier sends were, and a verification link
lives 24 h, so counting all of a challenge's sends whenever one was recent would let one send an
hour hold the value at its limit for every account. The short window (`otp.resend_after`) and
the hourly limit (`otp.max_sends_per_hour`) are configuration *(cfg)*; the long window is fixed at
1 h, below which no retention of these rows may go (TDD-08 §3.1). The lock makes the check and the send
exact: two concurrent sends to one value from different accounts cannot both pass. It is taken
after the account, flow and challenge locks and held until commit; a use case sending to several
values checks them in one order, by type, then by value: an email change that the old address
must confirm sends to two values of one type.

A resume request (TDD-02 §4) sends to one value for up to three flows. It checks the limits once
for all of them, under the one lock: the short window must have room, and the messages are sent,
newest flow first, while the long window has room. Each is recorded in `challenge_sends`, so each
counts in the long window; with the default of one send per short window, the next request within
it sends none. Checking each message alone would let that one send reach only the first flow.

The 15-minute cooldown after an exhausted challenge (L-9) is checked the same way, on `closed_at`
of the challenges to that value closed unconsumed with `attempts >= max_attempts`: no close reason
is stored for a challenge, and this is what exhausted means (TDD-02 §2.2).

## 6. SMS budget (L-13)

- A row per hour (UTC) in `sms_budget` (TDD-01 §4). The transaction that writes an SMS delivery row first takes its unit with one `INSERT … ON CONFLICT DO UPDATE … WHERE sent < limit`, so concurrent replicas never pass the budget, and a transaction that rolls back gives its unit back.
- **It is the last lock of a transaction**, after the address locks (§5): one row serves the whole deployment, so a transaction holding it must not wait for a lock another sender may hold (TDD-01 §4.2). Nothing but messages by SMS takes it.
- A resume that sends several messages takes a unit for each, and sends as many as the budget has.
- Over budget, the send is refused: the user sees `UNAVAILABLE` with `Retry-After`, the time to the next hour, and the alert `Auth1SMSBudgetExhausted` (TDD-08 §5.4) fires. The step rolls back: a registration or an invitation's acceptance is not made without its code.
- **Before any lookup** (I-20), a request for a sign-in code or a resume by SMS reads the budget, without a lock, and answers `UNAVAILABLE` when it is spent, whoever the number belongs to. Registration reads it there too, before it hashes. When the budget runs out between that check and the send, a sign-in code or a resume answers its usual `202`, sends nothing, and the audit says so.
- **Accepted risk.** With exactly one unit left, somebody who asks for a code and then finds the budget spent learns that the number has an account. Learning it takes the whole budget of an hour, and raises the alert.
- **A security notice** by SMS (TDD-06 §7) takes a unit too. Over budget it is skipped: what it is about goes on, and the audit entry says so. *(accepted risk)* Somebody who spends the budget silences these notices until the hour ends; only a deployment without email, or a change made by support, sends any by SMS.
- **Calling codes** outside `calling_codes` never reach this point (TDD-01 §2.3). That is the first defence against toll fraud.

## 7. Overload

- **Argon2id semaphore** (TDD-03 §1.3). Waiting past `queue_timeout` answers `503 UNAVAILABLE` with `Retry-After: 1`. The metric `auth1_hash_queue_seconds` and the alert `Auth1HashingSaturated` (TDD-08 §5.4) follow it.
- **HTTP server timeouts:** read header 5 s, read 10 s, write 15 s, idle 60 s. Bodies are limited to 64 KiB.
- **Database pool:** a bounded pool. A request waits at most `database.acquire_timeout` (2 s) for a connection, for a single statement as for a transaction, then gets `UNAVAILABLE` with `Retry-After: 1`. That is a failure, not a refusal: it is logged with its cause and not audited, since the audit would wait for the same pool. An attempt to connect ends after the DSN's `connect_timeout`, by default 5 s, so attempts to a host that does not answer do not hold the pool once it is back.

## 8. Redis windows

The existing sliding-window limiter (sorted sets, `rl:<rule>:<key>`) is kept for L-1, L-2, L-4,
L-5, L-8, L-12, L-14 and L-15. Keys are prefixed with `redis.prefix`.

Service operations are exempt from L-1: their callers arrive through a sidecar or a few service addresses, so a per-IP window would limit a whole service. They are authenticated and scoped (TDD-05) instead.

- **Fail open**, metric and alert on any Redis error. These limits slow abuse; the PostgreSQL controls protect accounts.
- **Headers** on `429`: `Retry-After`. *(guideline: also `RateLimit-Policy` and `RateLimit` when the IETF draft is final)*.

## 9. Bot defence port

A `BotDefence` port whose only adapter in 1.0 allows everything. Registration, resume, reset requests
and requests for a sign-in code call it with the request's context: what is asked, the client, the
`Origin` and the client IP, never the identifier. The call comes after the per-IP limits (a
registration counts L-8 later, once it knows how many messages it will send) and before any lookup, so
its refusal, `RATE_LIMITED`, says nothing about an account, also where the endpoint
otherwise always answers `202`. A product can later add CAPTCHA or risk scoring here (SDD O-8).

## 10. To be detailed

- Device binding for native clients.
- Whether L-3 should also slow the `untrusted` bucket per IP, to stop one IP from delaying many accounts' untrusted buckets cheaply (it can today, which only costs those accounts' owners on new devices).
- Default values for `sms_budget_per_hour`, from the product's expected volume.

---
paths:
  - "internal/adapters/{redis,botdefence}/**"
  - "internal/http/clientip/**"
  - "internal/http/middleware/ratelimit*.go"
  - "internal/app/{ratelimit,smsbudget,botdefence}*.go"
  - "internal/adapters/postgres/smsbudget*.go"
  - "internal/testing/redistest/**"
  - "cmd/auth1/{ratelimit,limits,overload}*.go"
  - "internal/testing/fakes/{ratelimiter,smsbudget,botdefence}*.go"
---

# Rate limits, SMS budget and bot defence

## Rate limits (TDD-07 §1, §2, §8)

- `app.RateLimiter` (`Hit`) is the sliding-window port and `app.RateLimits` the helper use cases call:
  `CheckIP(ctx, rule, ip)` (keyed by `app.IPKey`: IPv4 whole, IPv6 by /64) or `Check(ctx, rule, key)` for
  L-15's client id; it returns a `RATE_LIMITED` `*domain.Error` with `RetryAfter`, and nil when allowed or
  when the limiter errs (fail open).
- The rules are `app.Rule` constants named after their `rate_limits` keys; `newRateLimits` in
  `cmd/auth1/ratelimit.go` builds them.
- `internal/adapters/redis` is the adapter: one Lua script per hit at `<redis.prefix>rl:<rule>:<key>`, over
  TLS unless `redis.tls` is `mesh` or, when empty, the environment is `development` (`config.LinkTLS`, also
  `telemetry.otlp_tls`), scored by `app.Clock`, refused hits not counted, every call bounded at 100 ms with
  no retries; it records `auth1_rate_limited_total{rule}` and `auth1_rate_limiter_errors_total`.
- `serve` registers `redis` as a non-critical readiness check.
- The client IP comes from `internal/http/clientip` (`Resolver` over `http.trusted_proxies`, its middleware
  installed by the router for every request via `server.Options.ClientIP`; read it with `clientip.From(ctx)`
  and pass it into commands; never log it).
- L-1 is `middleware.RateLimit`, in `server.Options.APIMiddleware`, which runs on the API routes and every
  404 (not the probes or `/dev`); `gen.ServiceRoute(basePath)` exempts service operations.
- Tests use `fakes.NewRateLimiter` (counts, no window; `Fail(err)`) and `internal/testing/redistest` (`Addr`
  with a per-test `Prefix`, needing `redistest.Main` in `TestMain`; `NewServer` with `Stop`/`Start`, which
  does not).
- The Docker gate and the restart proxy of pgtest and redistest live in `internal/testing/dockertest`.

## SMS budget (L-13, TDD-07 §6)

- `app.SMSBudget` (`postgres.SMSBudget` on `sms_budget`, one row an hour) has `Take`, in the transaction
  that writes the message, and `Left`, which locks nothing.
- Only `Challenges.SendBatch` and `Notices` call `Take`, and both need the budget.
- **It is the last lock of a transaction** (G-5): after it `GetForUpdate` and `SendCounts` return
  `ErrLockOrder`, so send notices after every message of a challenge.
- Over budget a send is `app.ErrSMSBudgetSpent` (`UNAVAILABLE`, `RetryAfter` to the next hour): test a
  refused send with `refusedSend(err)`, never by its codes alone, and roll the step back, registration and
  `Accept` included.
- A notice is skipped (`NoticeOverBudget`) and the caller's audit gets `notice_skipped` or
  `recovery_code_notice_skipped`.
- The notice of a used recovery code is `SecondFactor.NotifyUsed(ctx, a, passed)`, called after the
  operation's own sends: `Reauthentication.Do` and `SignIn.Complete` do it; any other caller of `Verify`
  must.
- An operation that replaces or erases the codes calls `Reauthenticated.NotifyUsed` before its own notice,
  so that the last message is not about codes that are gone (`Do` then sends none).
- What sends an SMS without telling whether an account exists (`RequestOTP`, `RequestResume`) calls
  `Challenges.SMSAvailable` before any lookup; a budget spent after that answers the usual `202`, audited
  `skipped: sms_budget`.
- The delivery relay records `auth1_sms_sent_total` and `auth1_sms_budget_remaining` /
  `auth1_sms_budget_limit`.
- Tests: `mfaEnv.leaveSMS(t, n)` and `e.sms.stale` (`internal/app/smsbudget_pg_test.go`),
  `fakes.NewSMSBudget(n)`.
- `cmd/auth1/limits_test.go` reaches every limit L-1…L-15 at its default through the API (`limitServer.post`
  with a client address of its own; a new limit goes there), and `overload_test.go` has T-36 and R-5.

## Bot defence (TDD-07 §9)

- `app.BotDefence.Allow(ctx, BotCheck)`, whose only adapter is `botdefence.AllowAll`; `checkBot` runs in
  registration start, `RequestResume`, `Recovery.Request` and `RequestOTP` after their first per-IP limits
  and before any lookup; a refusal is an audited `RATE_LIMITED`.
- `BotCheck` never carries the identifier.
- Tests use `fakes.BotDefence` (`Refuse`).

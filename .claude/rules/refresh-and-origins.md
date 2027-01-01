---
paths:
  - "internal/app/{refresh,successors,origin}*.go"
  - "internal/http/middleware/browser/**"
  - "internal/http/handlers/refresh*.go"
  - "cmd/auth1/{refresh,successors,origin}*.go"
---

# Refresh, browser transport and client origins

## Refresh and browser transport (TDD-04 §3, §4)

- `app.Refresh` (`NewRefresh` refuses a missing dependency, a `Grace` outside (0,
  `app.MaxRefreshReuseGrace`] and an `IdleTTL` not above 0; `newRefresh` in `cmd/auth1/refresh.go`, mounted
  with `(*handlers.API).WithRefresh`) serves `POST /v1/sessions/refresh` in one transaction that locks only
  the session (`FindToken`) and reads the account and roles without a lock, so G-5 holds and nothing moves
  the account's version (a per-session revocation emits no event).
- The session's client must still be configured and the token come by its transport (`RefreshByCookie` /
  `RefreshByBody`; a mismatch is `SESSION_INVALID`), and a cookie client's `Origin` must be one of its own
  origins (`ORIGIN_NOT_ALLOWED`); neither revokes.
- A deleted account or an empty role intersection revokes (`account_deleted`, `roles_removed`, audit
  `session.revoke`); a current token `Rotate`s (I-3); a rotated one in the window (`Token.InGrace`, the
  database's judgement, never the app clock: R-3) answers `Sessions.Successor` again with a new access
  token; anything else is reuse (revoke `refresh_reuse`, audit `refresh_reuse`, `SESSION_INVALID`).
- Revoking refusals commit, then answer; `postgres.ErrSuccessorChain` is a fault (503), not reuse.
- Tokens are full or restricted from the status read now (T-8).
- `app.SuccessorErasure` is the job `successor-erasure` (lock 2, every 30 s; I-13).
- `internal/http/middleware/browser`: `CORS` (first in `APIMiddleware`: `Vary: Origin`, the exact allowed
  origin with credentials, preflights answered 204 before L-1) and `Guard` (after `RateLimit`: on unsafe
  methods of a `gen.Operation.Browser` operation — not a service one, body JSON or none — the refresh cookie
  without `Origin` or an `Origin` outside the clients' union is `403 ORIGIN_NOT_ALLOWED`, a non-JSON body
  `422`); it keeps the cookie (`browser.RefreshCookie`) and `browser.Origin` for handlers.
- The allowed origins are `clients[].origins`.
- A cookie request answered `SESSION_INVALID` clears the cookie through `problem.WithSetCookie`.
- Tests: `internal/app/refresh_*_pg_test.go` (`newRefreshEnv` over `newMFAEnv`, `backdate`),
  `internal/app/successors_pg_test.go`, `internal/http/middleware/browser`, `cmd/auth1/refresh_test.go`
  (`startRefreshServer`) and `cmd/auth1/successors_test.go`.

## Client origins (TDD-04 §4.2)

- beyond `Guard`'s union, each browser use case that knows the client checks the `Origin` against that
  client's own with `app.ClientOrigins.Check` (`ORIGIN_NOT_ALLOWED` for an `Origin` present and not the
  client's; none passes, as a native call; a client with no origins admits none).
- The handler passes `browser.Origin(ctx)` as the command's `Origin`; `clientOrigins` in
  `cmd/auth1/refresh.go` fills `RegistrationOptions`, `SignInOptions` (enrolment uses its sign-in's) and
  `RecoveryOptions.Origins`.
- The client comes from the body (`client_id`: sign-in, registration start, resume request, reset request;
  checked right after the client is known) or from the flow found by handle or link (registration verify,
  resend, link confirm and complete, sign-in second step, enrolment start and confirm, reset start and
  complete; checked after the unlocked find, before any transaction).
- Each refusal is audited like the step's other refusals and writes nothing else.
- A resume code names no client: `VerifyResume` drops the candidates whose flow's client refuses the
  `Origin` before any try, so the answer stays the same `CODE_INVALID` (I-20), and `VerifyOTP` answers a
  foreign `Origin` that same way.
- Tests: `internal/app/registration_origin_test.go` (`testOrigins`, also in the pg environments),
  `internal/app/origin_pg_test.go` (`tables` digests every table but the audit) and
  `cmd/auth1/origin_test.go` (`regServer.postFrom`).

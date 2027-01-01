---
paths:
  - "internal/http/middleware/bearer/**"
  - "internal/http/handlers/me*.go"
  - "internal/app/{me,mysessions,access,tokensession}*.go"
  - "cmd/auth1/me*.go"
---

# Bearer requests and /v1/me

## Bearer requests (TDD-04 §1, §2)

- `internal/http/middleware/bearer` (`bearer.New`, refusing a missing dependency; `newBearer` in
  `cmd/auth1/me.go`) is in `server.Options.APIMiddleware` after `caller.Resolver` and before idempotency.
- It passes every operation that is not a bearer one (`gen.Operation.IsBearer`).
- It takes exactly one `Bearer` value, validates it with `tokens.Validator.Validate` only (every client's
  audience and the self audience, so a service token is `TOKEN_INVALID`), then reads the session through
  introspection's `app.IntrospectionStore` and decides it with `app.TokenSession`, as introspection does: a
  session unknown, revoked, expired, or of another account or client, or an account that can hold no token
  (pending, deleted), is `401 TOKEN_INVALID` with `WWW-Authenticate: Bearer error="invalid_token"` (`Bearer`
  when none was sent); a validator or store fault is `503`.
- The principal is restricted when the token is or the account is suspended or banned **now** (SDD §8.1), so
  a full token of an account suspended since does not outlive the change.
- A restricted principal on an operation without `x-auth1-restricted: true` (`gen.Operation.Restricted`;
  routegen refuses it on an operation without `bearer`) is `403 ACCOUNT_RESTRICTED`, before any handler, so
  a new operation is restricted by default (T-28).
- On an operation that also takes `refreshCookie` (sign-out), a request carrying the cookie with no
  `Authorization`, or whose token is refused as invalid or for its session (an expired token, say), passes
  without a principal, so the handler signs out by the cookie; the middleware never clears the cookie (a
  `503` keeps it, to retry).
- Each refusal logs only the request id, route pattern and decision.
- Handlers read `bearer.From(ctx)` (a `Principal`: account, session, client, restricted) and copy it into an
  `app.CurrentSession`, never headers or the token; both print and log redacted; without one they answer
  `TOKEN_INVALID`.
- `app.Me` (`newMe`, `(*handlers.API).WithMe`) serves `getMe` (roles ∩ the client's `allowed_roles`, `[]`
  unless active; identifiers masked by `identifier.Type.Mask`: `MaskEmail`, `MaskPhone`; a type no longer
  configured shows `•••` and logs its type), `listMySessions` and `updateMe` (under the account lock
  `fullAccess` re-checks the status, `TOKEN_INVALID` or `ACCOUNT_RESTRICTED` for a status change that raced
  the middleware; `Accounts.SetProfile`, `account.profile_updated` with the changed fields, audit
  `profile.update`, and the answer built in the same transaction, so a committed change never answers an
  error; a change that changes nothing rolls back).
- `app.MySessions` (`newMySessions`, `WithMySessions`) serves `revokeMySession` (session lock only,
  `user_revoked`, audit `session.revoke`), `signOutOtherSessions` (account lock, `fullAccess`, the caller's
  session live, `RevokeAllExcept`, audit `session.revoke_others`) and `signOut` (the access token's session,
  else the cookie's found by `FindToken`, so a just-rotated token still ends it; `signed_out`, audit
  `session.sign_out` with `via`; to a request that carried the cookie the handler clears it on a 204 and on
  a final 4xx, but not on a 429 or 503, where the session may still be live).
- Each checks the Origin against the client's own and emits no event; a session revoked already answers as a
  success and writes nothing.
- `app.RequestMeta` is the Origin and client IP: these operations declare no `User-Agent`, so their audit
  rows have none.
- Tests: `internal/http/middleware/bearer` (`TestBearerRestricted` sweeps every bearer operation),
  `internal/app/me_pg_test.go`, `me_update_pg_test.go` (`newMeEnv`), `mysessions_pg_test.go`
  (`newMySessionsEnv`), `internal/http/handlers/me_test.go` (`meRig` puts a principal in the context) and
  `cmd/auth1/me_test.go` (`signInServer.call`, `nativeTokens`, `resign` / `resignWith` for a token with
  other claims).

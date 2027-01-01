---
paths:
  - "internal/http/middleware/{caller,idempotency}/**"
  - "internal/app/{caller,clientcredentials,idempotency}*.go"
  - "internal/app/clientcreds/**"
  - "internal/adapters/clientkeys/**"
  - "internal/adapters/postgres/{clientassertions,idempotency}*.go"
  - "internal/testing/assertiontest/**"
  - "internal/http/handlers/clientcredentials*.go"
  - "cmd/auth1/{serviceauth,clientcredentials,idempotency}*.go"
  - "test/idempotency/**"
---

# Service callers, client credentials and idempotency

## Service callers (TDD-05 §1, §3)

- `internal/http/middleware/caller.Resolver` is in `server.Options.APIMiddleware` after
  `middleware.RateLimit`.
- It finds the operation before dispatch with `gen.Match(basePath)` (by route pattern; `gen.ServiceRoute` is
  built on it; the schemes are `gen.SchemeWorkload` and `gen.SchemeServiceToken`) and passes every operation
  that is not a service one through.
- For a service operation it resolves the caller by the credentials both `service_auth.mode` and the
  operation's security accept: a configured workload identity wins; in mode `both` an unconfigured one
  yields to a valid service token; none gives `401 TOKEN_INVALID` (an unset mode, development only, accepts
  none).
- It then checks `x-auth1-scope` (`403 CALLER_NOT_ALLOWED`:
  `auth1_service_calls_denied_total{caller,scope}`, with `caller="unknown"` for a workload identity not in
  `service_auth.callers`; an `auth_audit` row `service_call_denied` written outside any transaction; a log
  line with only the request id, route pattern and decision; a failed audit write is logged and the call
  still refused), then `Auth1-Actor` (one value, 1–128 of `\x20-\x7E`, else `422 VALIDATION_FAILED`).
- Handlers read `caller.From(ctx)` (a copy), never headers.
- Identity headers count only when the TCP peer (`RemoteAddr`, not `clientip`) is in `trusted_sidecar_cidrs`
  (an IPv4-mapped range counts as the IPv4 range); XFCC gives the first `URI` of its only element
  (`xfccURI`, fuzzed); `peer_cert` reads `r.TLS.VerifiedChains`, though nothing terminates TLS yet.
- Service tokens go through `caller.TokenVerifier` (client credentials, below).
- `caller.New` refuses missing dependencies and a header-sourced mesh mode with no header name.
- `loadServiceAuth` in `cmd/auth1/serviceauth.go` maps the config for `config check` and `serve`, refusing a
  sidecar entry that is not a CIDR, an empty or repeated caller identity and (with client credentials) a
  service client without a caller entry; `serve` warns for a sidecar range beyond loopback, for service
  tokens with no verifier and for `peer_cert`.

## Client credentials (TDD-05 §2)

- `POST /v1/oauth/token` is `clientcreds.Service.Issue` (`internal/app/clientcreds`), mounted with
  `(*handlers.API).WithClientCredentials` (none: `404`) by `newClientCredentials` in
  `cmd/auth1/clientcredentials.go` when `service_auth.mode` accepts client credentials.
- It checks the form, then the assertion in TDD-05 §2's order (header before any key lookup, signature
  before aud, times and `jti`, scope before the replay insert), and answers RFC 6749 JSON, never problem
  details: every assertion failure is the same `401 invalid_client` (`clientcreds.Error.Reason` is for logs
  and tests only); keys that cannot be had, a store failure or no signing key go to the problem writer as
  `503`.
- A client's scopes are its `service_auth.callers` entry with `identity` = the client id (`loadServiceAuth`
  refuses a client without one).
- `app.ClientKeys` is `clientkeys.Store` (`loadClientKeys`, for `config check` and `serve`; `Run` re-reads
  `jwks_file` every 30 s; `jwks_uri` is fetched on demand outside any transaction, cached 10 min, refetched
  at most once a minute per client, a waiting caller giving up with its context, and logged without the URI;
  `Parse` reports the keys it skips, which the store warns of; `serveDeps.jwksClient` replaces its HTTP
  client in tests).
- `postgres.ClientAssertions.Record` (`client_assertions`, until `exp` + 30 s) is the one statement that
  decides a replay.
- The token is `tokens.Issuer.IssueService` (`typ: at+jwt`, `aud` the service audience, `sub` = `client_id`,
  `scope`), signed before the `jti` is recorded so a signing failure leaves the assertion usable;
  `tokens.Validator.ValidateService` fills `caller.TokenVerifier` (`serviceTokens`) and accepts only that
  audience and exact claim set, while `Validate` refuses a service token, so neither kind passes for the
  other (`config.Validate` keeps the service audience apart from user tokens').
- L-15 counts a client once its assertion has verified, before the `jti` is recorded; past it
  `clientcreds.Error.RetryAfter` is set and the answer is `429` with `Retry-After` and `invalid_client`.
- The purge job deletes expired `client_assertions`.
- Tests mint assertions with `internal/testing/assertiontest` (`NewClient(t, id, "RS256"|"ES256")`, `JWKS`,
  `Public`, `Mint` with `Claims`, `Header`, `SignedBy`, `Unsigned`, `HMAC`); `startCCServer` in `cmd/auth1`
  runs `serve` with a client.

## Idempotency (TDD-05 §4, I-9)

- `gen.Operation.Idempotent` marks the operations taking `Idempotency-Key` (routegen refuses it on one that
  is not a service operation), and `gen.IdempotentRoute` matches them.
- `internal/http/middleware/idempotency.New` (refusing a missing `Match`, `Problems` or `MAC`) is in
  `server.Options.APIMiddleware` after `caller.Resolver`: it checks the key (one value, 1–255 of
  `\x21-\x7E`, else `422`), MACs `method ‖ 0x00 ‖ escaped path ‖ 0x00 ‖ JCS(body)` (`RequestHash` over
  `app.RequestMAC`, `github.com/gowebpki/jcs`; a body that is not I-JSON is `422`) and keeps an
  `app.IdempotencyRequest` (caller `<kind>:<id>`; it prints, logs and marshals without the key) for
  `idempotency.From`; it opens no transaction.
- A use case opts in by calling `app.Idempotency.Run(ctx, req, op, render)` outside any transaction, around
  its transactional part (its own `Do` inside `op` joins).
- `Run` refuses a request without caller, key or hash; `Claim` must be the transaction's first lock (else
  `ErrLockOrder`) and waits for a concurrent holder at most 5 s (then `503`); a stored row replays or is
  `IDEMPOTENCY_KEY_REUSED`.
- Otherwise `op` runs under `app.Savepoints` (`postgres.UnitOfWork.Savepoint`, which restores the lock and
  event records when `op` errs, so a refused operation moves no version; a failed rollback matches
  `app.ErrSavepointRollback`) and `render(opErr)` returns the response and an error.
- A 2xx for a success commits with `op`'s effects, a 4xx for a refusal commits only the response; anything
  else (5xx, 429, a status not matching `op`'s result, a body over `app.MaxStoredBody`, a render error)
  stores nothing.
- Handlers render with `idempotency.Render` (a strict response's `Visit…` method; only status,
  `Content-Type` and body are kept) or `RenderError` (which neither writes nor logs an unexpected error),
  always send what `Run` returns with `idempotency.Write` (strict handlers return an `idempotency.Response`
  wrapped in a one-method type for the operation), and write `Run`'s error with the problem writer.
- `postgres.IdempotencyKeys` seals `{content_type, body}` in `response` (`bytea`, migration `000004`); rows
  older than `retention.idempotency_keys` are claimed again.
- Refusal audits stay after `Run`, outside the transaction.
- `test/idempotency` runs it end to end behind a test-only handler (T-26).

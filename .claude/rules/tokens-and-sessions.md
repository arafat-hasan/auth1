---
paths:
  - "internal/app/tokens/**"
  - "internal/domain/session/**"
  - "internal/app/{sessions,introspection,tokensession,access}*.go"
  - "internal/adapters/postgres/sessions*.go"
  - "internal/http/handlers/introspection*.go"
  - "cmd/auth1/introspection*.go"
  - "internal/testing/fakes/keys*.go"
---

# Access tokens, sessions and introspection

## Access tokens (TDD-04 §1, §6 steps 1–2)

- `internal/app/tokens` takes the ports only; `NewIssuer` and `NewValidator` return an error for a `Config`
  they cannot use (no issuer, a TTL not above 0, a client audience empty, repeated or equal to the self
  audience, which `config.Validate` also refuses: SDD D-5).
- `tokens.Issuer.IssueAccess(Session, Account, Client)` signs exactly the §1 claims with `typ: at+jwt`: an
  active account gets the client's audience and its roles ∩ `allowed_roles`, sorted; a suspended or banned
  one the self audience (`tokens.self_audience`, else `http.issuer`) and `roles: []`.
- Any other status, a session of another client, or a missing id, audience or sign-in time is
  `ErrNotIssuable`; with no signing key the error matches `app.ErrNoSigningKey`.
- `Access` prints and logs without its token.
- `tokens.Validator.Validate(token)` refuses with one of `ErrMalformed`, `ErrType`, `ErrUnknownKey`,
  `ErrAlgorithm`, `ErrSignature`, `ErrClaims`, `ErrIssuer`, `ErrAudience`, `ErrExpired`, `ErrNotYetValid`,
  all matching `errors.Is(err, tokens.ErrInvalid)` and none holding token text; a published key that cannot
  verify is `ErrKeyUnusable` (a server fault, not matching `ErrInvalid`).
- It accepts only a compact, unpadded base64url JWS of at most 8 KiB whose header is `alg`, `kid`, `typ`;
  the `alg` must be the published key's own; claims are typed and consistent; `iss` is exact; `aud` is the
  self audience for a restricted status (`Claims.Restricted`) and a client's audience
  (`Config.ClientAudiences`) for an active one; refused on or after `exp` + `tokens.Leeway` (30 s) and
  before `nbf` or `iat` − 30 s.
- Key nothing on the token string (signatures are malleable); use `Claims.ID`.
- Tests sign with `fakes.NewKeys()` (RS256 and ES256, `SetActive`, `Unpublish`, `NoSigner`, `FailSign`,
  `Unsynced`, `Private` for forging).

## Sessions (TDD-04 §2, §3)

- `app.Sessions` (`postgres.Sessions`) stores `session.Session` / `session.Token`
  (`internal/domain/session`, with the `RevokeReason`s, refused when unknown with
  `session.ErrRevokeReason`); callers pass token hashes (`crypto.SHA256`) and the successor's raw value as a
  redacting `session.Secret`, sealed at `app.NewKeyPlace("refresh_tokens", "successor_enc", <presented
  token_hash>)`.
- Every stored time but the caller's `AuthTime`, and every comparison, is the database's `now()`:
  `Session.Live` and `Token.InGrace` are computed in SQL, so tests back-date rows rather than use a fake
  clock.
- `FindToken` locks the session without the account, then reads the token in a second statement (one joined
  `FOR UPDATE OF s` would return the token as it was before a racing rotation); `LockSession` locks one of
  the account's sessions (`NOT_FOUND`).
- `Create` and `RevokeAll` / `RevokeAllExcept` need the account lock, `Rotate`, `Successor` and `Revoke` the
  session lock (`ErrLockOrder`), and `Accounts.GetForUpdate` refuses once a session is locked (G-5).
- `Rotate` is one statement, conditional on `rotated_at IS NULL` (I-3); `Successor` follows at most 3 steps
  within the grace window, and a stored successor gone missing is `postgres.ErrSuccessorChain`, not reuse;
  `EraseSuccessors` (for the retention job) nulls `successor_enc` past the window (I-13).

## Introspection (TDD-04 §6, SDD D-12)

- `POST /v1/introspect` (form only; `tokens:introspect`) is `app.Introspection` (`NewIntrospection` refuses
  a missing dependency or no `Clients`; `newIntrospection` in `cmd/auth1/introspection.go`, mounted with
  `(*handlers.API).WithIntrospection` with the `auth1_introspections_total{caller, active}` counter, which
  counts each 200 only).
- Steps 1–2 are `app.AccessTokens`, filled by `tokens.Validator.ValidateAccess` over `Validate` (one parser;
  `tokenConfig(cfg)` is shared with client credentials): a refusal matches `app.ErrAccessTokenInvalid`, an
  unusable key `app.ErrSigningKeyUnusable`, and a `kid` not found while `PublicKeys.Published` says the set
  is not known yet `app.ErrPublishedKeysUnknown` (checked after `Key` found nothing, then validated once
  more if the set became known meanwhile; `Validate` itself still calls it `ErrUnknownKey`).
- Step 3 is `app.IntrospectionStore`, `postgres.Sessions.IntrospectSession` (also the bearer middleware's
  read), decided by `app.TokenSession` (shared with the middleware): one `SELECT` joining `sessions` and
  `accounts` on primary keys, outside any transaction, locking nothing, `live` from `sessionLive` at the
  database's `now()`.
- A token of a client no longer configured (read nothing), an unknown, revoked or expired session, one whose
  account or client is not the token's, or an account that `account.Introspection` does not make active
  (pending, deleted) is `Introspected{}` (`Active` nil), answered as exactly `{"active":false}`; otherwise
  `Introspected{Active: &ActiveToken{…}}`, the token's own claims (`sub, aud, sid, client_id, roles, status,
  amr, exp, iat, jti`; no `iss`) with the account's status **now** (T-8).
- Every 200 has `Cache-Control: no-store`; a missing or empty `token` (the binder does not check `required`,
  and a JSON body binds nothing) or a `token_type_hint` other than `access_token` is `422`; a store failure,
  an unusable key or unknown keys is `503`, never inactive (a request whose context ended logs at Debug, not
  Error).
- No audit row; an inactive answer logs a fixed `reason` at Debug with the caller id only.
- The audience is not compared with the caller (T-24).
- `gen.Routes` refuses a query string on a `gen.Operation.Form` operation (`introspectToken`,
  `issueServiceToken`) with `gen.ErrFormQuery` (`422`), as the generated binder's `ParseForm` reads the
  query too.
- Tests: `internal/app/introspection_test.go` (fake ports),
  `internal/adapters/postgres/sessions_introspect_test.go`, `internal/app/tokens/access_test.go`
  (`syncingKeys`), `internal/http/handlers/introspection_test.go` (`newIntrospectRig`) and
  `cmd/auth1/introspection_test.go` (`startIntrospectServer`: the client-credentials server plus mesh
  callers `introGateway`, `introNotifier`; `forgeClaims` re-signs with the example key).

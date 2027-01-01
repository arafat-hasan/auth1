# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project status: redesign for 1.0

auth1 is being rebuilt to a new design. **The design documents are the source of truth for new
work.** The pre-1.0 prototype was removed in WP-00 and is kept only in git history; 1.0 has a
fresh schema (migrations restart at `000001`) and no compatibility with the prototype's API,
tokens or data. Nothing runs in production, so no migration path is needed.

| Document | Role |
|---|---|
| `docs/design.md` | SDD: needs, decisions D-1…D-19, state models, invariants I-1…I-21, threat model, acceptance tests T-1…T-38 |
| `docs/tdd/TDD-01` … `TDD-08` | TDDs: how each area is built (schema, flows, MFA, tokens, service access, events, abuse, operations) |
| `api/openapi.yaml`, `api/asyncapi.yaml` | Contracts. Wire shapes are final here |
| GitHub issues: roadmap #69 → milestone issues #60–#68 → work packages `WP-NN` (label `work-package`) | The implementation plan. Read a work package with `gh issue view <n>`; its step plan goes in the issue under `## Steps` when work starts. Branch `wp-NN-<slug>`, one PR per work package with `Closes #<n>`. See `docs/plan/README.md` |

Rules for design and implementation work:
- When a TDD needs to change a decision, change the SDD first. When a contract and a TDD disagree on a wire shape, the contract wins and the TDD is corrected.
- Keep the code product-agnostic: no product names in code, default config or migrations (D-1).
- Key 1.0 choices that differ from the prototype:
  - UUIDv7 ids;
  - Argon2id with a pepper (not bcrypt);
  - **optional TOTP MFA** with recovery codes: per account, and a client may require it (`mfa: required`);
  - every account has a password;
  - opaque rotated refresh tokens in PostgreSQL (no Redis blacklists);
  - restricted tokens use auth1's own audience;
  - workload identity or client credentials for services (no static API keys);
  - Redis only for per-IP rate-limit windows.
- Docs use British spelling and the existing plain style; mark advisory TDD text *(guideline)*.

## Commands

```bash
make build                 # bin/auth1 with version and commit from git
make test                  # go test -race -timeout 45m ./...
make e2e                   # the acceptance suite (SDD §15) on its own stack; E2E_RUN='^TestT(9|14)[A-Z]' picks cases
make zap                   # the ZAP scan of the running stack; ZAP_REPORT_DIR=<dir> keeps the report
make lint                  # go vet + golangci-lint v2 (.golangci.yml)
make vuln                  # govulncheck ./..., also run every day (TDD-08 §10.1)
make generate              # go generate ./...: internal/http/gen from api/openapi.yaml (CI fails if stale)
make spec-lint             # vacuum (api/vacuum.yaml) on openapi.yaml, AsyncAPI CLI on asyncapi.yaml
make spec-diff             # oasdiff breaking against the newest v* tag (warn-only in CI until v1.0.0)
./bin/auth1 version        # version, commit, Go version
./bin/auth1 config check --config config.example.yaml   # load and validate a configuration
AUTH1_APP_ENVIRONMENT=development AUTH1_DELIVERY_ADAPTER=capture ./bin/auth1 serve --config config.example.yaml   # API on :8080, metrics on :9090
AUTH1_APP_ENVIRONMENT=development make migrate ARGS="status --config config.example.yaml --dsn-file testdata/example/secrets/db/migrator-dsn"   # also up, down [N]
./bin/auth1 migrate create <name>   # next numbered empty pair in migrations/
./bin/auth1 keys list --config … --actor <name>   # operator commands: keys, sessions, outbox, crypto, accounts (TDD-08 §1)
make compose-up            # the whole stack in Docker, ready on :8080; make compose-down removes it and its data
make check-alerts          # promtool on deploy/prometheus: the rules and their tests
make image                 # container image auth1:dev (IMAGE=… to name it), stamped like make build
make check-image check-compose check-k8s   # the CI checks of the image, the stack and deploy/k8s
```

The example's DSNs point at `localhost:5432/auth1` without TLS, so they need
`AUTH1_APP_ENVIRONMENT=development`: `testdata/example/secrets/db/dsn` is `auth1_app`'s (for
`serve`) and `migrator-dsn` is `auth1_migrator`'s (for `migrate`), each with the role's name as
its password. A local database to match:

```bash
docker run -d --name auth1-pg -p 5432:5432 -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=auth1 postgres:18
psql postgres://postgres:postgres@localhost:5432/auth1 -f deploy/postgres/roles.sql \
  -c "ALTER ROLE auth1_migrator PASSWORD 'auth1_migrator'" -c "ALTER ROLE auth1_app PASSWORD 'auth1_app'"
```
 Tests that need PostgreSQL use Docker: they skip without it,
unless `AUTH1_REQUIRE_DOCKER=1` (set in CI), which makes them fail.

Runbooks (TDD-08 §6): `docs/runbooks`, one file for each entry of §6, with the same six sections, and
`README.md` with the alerts and the shared commands. `test/deploy/runbooks_test.go` checks them, so a
renamed command, flag, metric, log message, configuration key or column fails there: correct the runbook
too. In a runbook, quote a log message as `"msg":"…"`, search the logs with `grep -E '…'`, whose alternatives
are checked too, and give SQL as one read-only statement whose first line is `-- role: auth1_app`; the test
runs it. An `auth1` command in a code block is run up to the reading of its configuration, so a new
placeholder goes in `placeholders`. `TestOperatorJob` runs the index's shell function against a stub of
`kubectl`, and `make check-alerts` parses the PromQL.

Deployment (TDD-08 §8, WP-84): the root `Dockerfile` copies only `cmd`, `internal` and
`migrations`, and `.dockerignore` is an allow-list: a new top-level directory the binary needs goes in
both. Base and stack images are pinned by tag and digest, each written out after `image:` (Dependabot cannot
update one behind a YAML anchor); a new `go.mod`, Dockerfile or compose file with one goes in
`.github/dependabot.yml` (`TestDependabotCovers`). `deploy/compose` (its README has the
variables) runs auth1 as `auth1_app` after `roles` and `migrate`; `ready` is healthy when `/readyz`
is, since the auth1 image has nothing to probe with, so `up --wait` waits for auth1.
`AUTH1_SECRETS_DIR` mounts another directory as `/secrets`, whose keyrings can be replaced while the
stack runs. `deploy/compose/notification` is the fake notification service (standard library only,
own image): `GET :8025/messages?to=` answers as `/dev/messages` does. Any peer on a Docker network is
a trusted proxy and sidecar there, so a test picks its client IP with `X-Forwarded-For` and its service
identity with `X-Forwarded-Client-Cert: URI=…` (add the caller to `deploy/compose/auth1/config.yaml`).
`test/deploy` holds `deploy/k8s` to the configuration it mounts (memory from `passwords.argon2`, grace
period, every secret file mounted, no `subPath`, service links off): a new secret file in the
configuration needs its Secret and mount in both pods.

End to end (TDD-08 §9): `test/e2e` (build tag `e2e`; `trace_test.go` has none) runs each case T-n of
SDD §15 as one `TestT<n>…` against the built image: `TestMain` brings up `deploy/compose` with
`stack/compose.yaml` on free ports, four auth1 services on one database: `s.a`, `s.b` (a replica; hold
`s.replicaB` to restart it or need it up), `s.policy` (the other setting of cases with two, `policyConfig`) and
`s.small` (one hashing slot). `AUTH1_E2E_PROJECT=<name> AUTH1_E2E_KEEP=1` keeps the stack between runs; take
it down after changing `stack/`. The cases run in a second process of the test binary (`runCases`), so that `run`
saves the logs and takes the stack down after a panic, a timeout or Ctrl-C too; a run of no case fails. A new case in the SDD table fails `make test` until it has its
test.
`newClient(t)` checks every exchange against the contract and sends each request from an address of its
own, so per-IP limits keep their defaults; back-date rows (`ageSends`, `exec`) instead of sleeping, wait with
`eventually`. T-9 looks for every string a client sent or got (`vault`) but the fields named in `public`: a
new public field of an answer goes there, a secret needs nothing. The fake service's `GET /requests` has the
delivery requests as they arrived.

Security (TDD-08 §9): `test/zap` seeds a stack of its own (`seed`: an account for each path, the contract with
live examples, ZAP's plan) and judges the scan (`check`). A new operation needs its example in `seed.go`
(`make zap` names one without), and an alert that is wrong a reason in `rules.yaml`, for its operations alone;
one whose first success uses up its credential goes under `once` there. A request counts as an attack only past
the limits and the credential checks (`reached`), and not if the seeding sent it.
`docs/security` is the ASVS 5.0 checklist and the threat review; `test/security` checks that each requirement is
there once and that every file, test and case named exists, so renaming one of those means correcting the row,
and a new threat in SDD §12 needs its row. A fixed finding changes its rows, the counts and the index.
`inventories.md` has the keys with their periods, the protection levels of the data and the logs: a new table, `bytea`
column or `_file` configuration key goes there, or `TestInventories` fails.

## Layout and guards

Code layout follows TDD-08 §2; every package has a `doc.go` naming the TDD section it implements.
The binary is `cmd/auth1` (cobra; `newRootCmd` in `root.go` is where subcommands are added).

`test/guard` holds the layering check (`TestLayering`), run by `make test` and in CI: from
`go list -deps` (plus files left out by build constraints), `internal/domain` imports nothing
internal, `internal/app` imports only `internal/domain` and `internal/app`, and
`internal/adapters` and `internal/http` do not import each other, and `internal/telemetry` imports
only `internal/config`. `TestMetricNames` fails on any `auth1_…` string literal that is not in the
TDD-08 §5.2 catalogue (`telemetry.InstrumentNames()`) or one of the two role names it exempts
(`notMetrics`); create instruments through `telemetry.Metrics`.

Time and ids (TDD-01 §1): use cases take `app.Clock` (wall time in UTC, for stored timestamps;
elapsed time keeps `time.Since`) and `app.IDGenerator` (UUIDv7). The adapters are
`system.Clock` (UTC, truncated to the microsecond, as `timestamptz` stores) and `system.UUIDv7`.
Tests use `internal/testing/fakes`: `NewClock` (moves only on `Set` / `Advance`; reads to the
microsecond, like `system.Clock`) and `NewIDs`, whose nth id is `fakes.ID(n)`.

`internal/config` loads YAML over the defaults in `Default()`, then `AUTH1_<PATH>` overrides
(resolved against the schema's scalar key paths); `Validate()` applies TDD-08 §3.1. Adding a key
means a field with a `koanf` tag, its default, and a line in `config.example.yaml` (tests check
the example lists every key with its default). The example's secret files are empty placeholders
under `testdata/example/`.

`middleware.SecurityHeaders` (TDD-04 §4.3) sets the headers of every answer; an answer that may be cached sets
its own `Cache-Control`.

HTTP (TDD-08 §2): `internal/http/server` builds the Chi router (`NewRouter(Options)`: middleware
via `Use`, `/livez` and `/readyz` at the root, API routes under `http.base_path` through
`Options.Routes`) and `Run`s the servers with the drain and shutdown sequence; `cmd/auth1/serve.go`
only wires it. Domain failures are `*domain.Error` with a `domain.Code`; only
`internal/http/problem` maps a code to its status (`(*problem.Writer).Write`). Readiness checks are
added with `health.Checker.Register`. Middleware reads the route pattern after routing, so it must
stay installed with `Use`; logs, spans and metric labels carry the route pattern, never the path.

Contract (TDD-08 §11, TDD-05 §3): `internal/http/gen` is generated by `make generate` and committed;
never edit `*_gen.go`. oapi-codegen v2 (a `tool` in `go.mod`, config `oapi-codegen.yaml`) writes
the types and `StrictServerInterface`; `internal/http/gen/internal/routegen` writes
`gen.Operations` (operation id → method, path, security schemes, `x-auth1-scope`, `Form` for a
form-encoded body) and `gen.Stub`
(every operation returns `gen.ErrNotImplemented`, answered `501`). routegen fails, naming the
operation, when a service operation (`workload` or `serviceToken`) has no `x-auth1-scope`, another
operation has one, or the scope is undeclared. Handlers embed `gen.Stub` and are mounted with
`server.Options.Routes = gen.Routes(si, problems)`, which answers bind failures with `422
VALIDATION_FAILED` (`413` for a body found over the limit while decoding; `problem.WriteBindError`). API tests check exchanges with `internal/testing/apitest`
(`apitest.New(t).Serve(t, h, req)`, libopenapi-validator). vacuum and oasdiff are `tool`s in
`tools/go.mod` (`go -C tools tool …`).

PostgreSQL (TDD-01 §4, §6): `postgres.Open` builds the bun pool on pgx from `database.dsn_file`
(read at start-up, never logged; outside `development` it refuses a DSN that does not verify the server's certificate). It is a
`pgxpool` under `database/sql`, so its settings are the pgxpool's (not `SetMaxOpenConns`), and every
wait for a connection, in a transaction or not, ends after `database.acquire_timeout` with
`UNAVAILABLE`, `Retry-After: 1` (R-5); code that answers a store failure with an error of its own
gives it a `RetryAfter` too;
`postgres.OpenProbe` builds the one-connection pool that the `/readyz` check pings.
`internal/app.UnitOfWork` is the transaction port; `postgres.UnitOfWork` runs one `READ COMMITTED`
transaction, a nested `Do` joins it, and an acquire timeout or a connection lost before
`COMMIT` is sent is `UNAVAILABLE`. A use case that changes an account locks it with
`Accounts.GetForUpdate`; `Do` then sets its version, before `COMMIT`, past the events
`postgres.Outbox` wrote about it (by one when none; TDD-06 §2), so nothing bumps the version by
hand. `Outbox.Event` needs that lock and `Outbox.Delivery` a transaction (I-7); both
`pg_notify('auth1_outbox', destination)`. `postgres.Audit` joins the transaction, or writes alone
outside one. Repositories take
their executor from `postgres.Conn(ctx, db)`: the open transaction, else the pool. bun uses `?`
placeholders. Migrations are plain SQL in `migrations/` (embedded as `migrations.FS`), run by
`internal/adapters/postgres/migrate` under an advisory lock; never edit an applied one.
Roles (TDD-01 §4.1): a DBA runs `deploy/postgres/roles.sql` once per database to create
`auth1_migrator` (runs the migrations, owns `public` and every object) and `auth1_app` (the
service: `USAGE` only, plus the per-table grants in the migrations); `000001` fails, naming the
role, without them. Every new table needs its explicit grants (`TestAppGrants`) and an index for
each foreign key (`TestForeignKeysIndexed`). Audit partitions come from
`auth_audit_create_partitions(months)`, a `SECURITY DEFINER` function that `auth1_app` may call.
`internal/testing/pgtest` (test files only, enforced by `TestLayering`) gives each test a database,
with the roles bootstrapped and the migrations run as `auth1_migrator`: `pgtest.DSN(t)` migrated
from a per-package template, `pgtest.Empty(t)` empty, both as superuser, and
`pgtest.As(t, dsn, pgtest.App)` the same database as another role; `pgtest.NewServer(t)` is a
container of its own, without the roles, that the test can stop and start. A package using
`DSN` or `Empty` needs `func TestMain(m *testing.M) { pgtest.Main(m) }`: `Main` removes the
shared container when the tests end, because the testcontainers reaper (Ryuk) cannot be relied on:
on a host whose `docker-proxy` does not pass on the client's disconnect, Ryuk never reaps.

Crypto (TDD-01 §3, TDD-08 §4): the ports are `app.FieldCrypto` (`Seal` / `Open` at an
`app.Place`, built with `app.NewPlace` or, for `refresh_tokens`, `app.NewKeyPlace`),
`app.BlindIndex` and `app.MAC`; callers tell failures apart with `errors.Is` on `app.ErrPlaceInvalid`,
`app.ErrCiphertextInvalid`, `app.ErrUnknownKey` and `app.ErrBlindIndexType`.
`internal/adapters/crypto` implements them, with `crypto.SHA256` for tokens and handles. Keyrings
are `ParseKeyring(data, otherState)` (a `keys:` list of `{id, key, state}`, one `active`; the
field keyring's other state is `decrypt`); `WatchedKeyring` holds the field keyring behind an atomic
pointer and its `Run` re-reads the file every 30 s, keeping the last good one when the file is bad and
setting `auth1_keyring_invalid{keyring}` at every poll (`WithInvalidGauge`).
`Key` and `Keyring` redact themselves under `fmt` and `slog`; never take key bytes out of them
for logging. `cmd/auth1/keys.go` loads the keyring and key files for `config check` and `serve`.
The example's `fields/`, `mac/mac.key` and `pepper/` are public development keys (`testdata/example/README.md`).

Passwords (TDD-03 §1): `internal/adapters/crypto/argon2id.Hasher` implements `app.PasswordHasher`
(`Hash`, `Verify` with `needsRehash`, `VerifyDummy`; passwords are `[]byte`). The pepper keyring is
a `crypto.WatchedKeyring` with other state `crypto.StateVerify`; `pepper_kid` is the key id as
plain decimal text. All three methods share one semaphore of `passwords.argon2.max_concurrent`
slots and return `app.ErrOverloaded` (503, `Retry-After: 1`) after `queue_timeout`. `New` computes
the dummy hash, so it takes one hash's time; `serve` builds it at start-up. Never hash inside a
transaction (G-4).

Signing keys (TDD-04 §5): `internal/adapters/keyring.Keyring` loads `keys.keyring_file` (`Load`
validates it; `config check` runs it), polls the file and its PEMs every 30 s, and syncs
`signing_keys` through `app.SigningKeyStore` (`postgres.SigningKeys`; every time comparison is the
database's `now()`). It implements `app.TokenSigner` (`Sign(payload, typ)`) and `app.PublicKeys`
(`Key(kid)`, `Published()`); handlers and use cases take the ports, never the adapter.
`handlers.API` (embeds `gen.Stub`) serves the JWKS and the server metadata. `serve` registers the
`keyring` readiness check and runs `Keyring.Run` beside the servers. Private keys never print
(`String`, `GoString`, `Format`, `LogValue`). The example keyring in
`testdata/example/secrets/signing` holds public test keys; a fresh database makes its key wait
`min_publish_before_use` (tests set `AUTH1_KEYS_MIN_PUBLISH_BEFORE_USE=0s`).

Access tokens (TDD-04 §1, §6 steps 1–2): `internal/app/tokens` takes the ports only;
`NewIssuer` and `NewValidator` return an error for a `Config` they cannot use (no issuer, a TTL
not above 0, a client audience empty, repeated or equal to the self audience, which
`config.Validate` also refuses: SDD D-5). `tokens.Issuer.IssueAccess(Session, Account, Client)`
signs exactly the §1 claims with `typ: at+jwt`: an active account gets the client's audience and
its roles ∩ `allowed_roles`, sorted; a suspended or banned one the self audience
(`tokens.self_audience`, else `http.issuer`) and `roles: []`. Any other status, a session of
another client, or a missing id, audience or sign-in time is `ErrNotIssuable`; with no signing key
the error matches `app.ErrNoSigningKey`. `Access` prints and logs without its token.
`tokens.Validator.Validate(token)` refuses with one of `ErrMalformed`, `ErrType`, `ErrUnknownKey`,
`ErrAlgorithm`, `ErrSignature`, `ErrClaims`, `ErrIssuer`, `ErrAudience`, `ErrExpired`,
`ErrNotYetValid`, all matching `errors.Is(err, tokens.ErrInvalid)` and none holding token text; a
published key that cannot verify is `ErrKeyUnusable` (a server fault, not matching `ErrInvalid`).
It accepts only a compact, unpadded base64url JWS of at most 8 KiB whose header is `alg`, `kid`,
`typ`; the `alg` must be the published key's own; claims are typed and consistent; `iss` is exact;
`aud` is the self audience for a restricted status (`Claims.Restricted`) and a client's audience
(`Config.ClientAudiences`) for an active one; refused on or after `exp` + `tokens.Leeway` (30 s)
and before `nbf` or `iat` − 30 s. Key nothing on the token string (signatures are malleable); use
`Claims.ID`. Tests sign with `fakes.NewKeys()` (RS256 and ES256, `SetActive`, `Unpublish`,
`NoSigner`, `FailSign`, `Unsynced`, `Private` for forging).

Flows (TDD-02 §2, TDD-07 §5): `app.Flows` (`postgres.Flows`) stores `flow.Flow` /
`flow.ChallengeRecord` (plaintext records in `internal/domain/flow/records.go`); callers pass the
handle hash (`crypto.SHA256`), the link hash and the OTP MAC, and it seals `pending_secret`,
`secret` and `target_value` and computes `target_bidx`. `Find`, `FindByHandle` and `FindLink` lock
nothing and answer every miss with the same `CHALLENGE_CLOSED` (I-20); then lock the account
(`GetForUpdate`), `LockFlow` (re-checks account and handle) and `LockChallenges`. The transaction
records locked flows and challenges, and a method without its prerequisite lock returns
`postgres.ErrLockOrder` before querying (G-5). `Attempt` (I-4), `RecordSend`, `CloseChallenge` and
`Complete` / `Cancel` (which erase secrets in the closing statement, I-5) are conditional SQL.
`RecordSend` also writes the send's `challenge_sends` row (migration `000002`), which `SendCounts`
counts per window after taking a transaction-scoped advisory lock on the address, so
check-then-send is exact (I-21); `ExhaustedSince` is the L-9 cooldown query.

Sessions (TDD-04 §2, §3): `app.Sessions` (`postgres.Sessions`) stores `session.Session` /
`session.Token` (`internal/domain/session`, with the `RevokeReason`s, refused when unknown with
`session.ErrRevokeReason`); callers pass token hashes (`crypto.SHA256`) and the successor's raw
value as a redacting `session.Secret`, sealed at `app.NewKeyPlace("refresh_tokens",
"successor_enc", <presented token_hash>)`. Every stored time but the caller's `AuthTime`, and every
comparison, is the database's `now()`: `Session.Live` and `Token.InGrace` are computed in SQL, so
tests back-date rows rather than use a fake clock. `FindToken` locks the session without the
account, then reads the token in a second statement (one joined `FOR UPDATE OF s` would return the
token as it was before a racing rotation); `LockSession` locks one of the account's sessions
(`NOT_FOUND`). `Create` and `RevokeAll` / `RevokeAllExcept` need the account lock, `Rotate`,
`Successor` and `Revoke` the session lock (`ErrLockOrder`), and `Accounts.GetForUpdate` refuses once
a session is locked (G-5). `Rotate` is one statement, conditional on `rotated_at IS NULL` (I-3);
`Successor` follows at most 3 steps within the grace window, and a stored successor gone missing is
`postgres.ErrSuccessorChain`, not reuse; `EraseSuccessors` (for the retention job) nulls
`successor_enc` past the window (I-13).

Identifiers (TDD-01 §2): `internal/domain/identifier` holds the `Type` interface (`Normalise`,
`VerifyMethods`, `CanSignIn`, `Variants`, `CheckPolicy`), the built-in `Email` and `Phone`
(`identifier.Builtin()`) and the `Registry`. `NewRegistry` checks the `identifiers` policy against
the types and returns `PolicyErrors`; `loadIdentifiers` in `cmd/auth1` runs it after `Validate`
for `config check` and `serve`. Refusals are `IDENTIFIER_NOT_ALLOWED` and never carry the value.
An empty `calling_codes` allows no phone. `TestSimpleFoldUnicodeVersion` fails when Go's Unicode
version changes: re-check `simpleFold` against CaseFolding.txt. Both normalisers are fuzzed (`FuzzEmail`, `FuzzPhone`: deterministic and idempotent).

Password policy (TDD-03 §2): `internal/domain/password.Check(password []byte, variants, Policy)
[]Reason` returns every reason that applies, in the order of `Reasons()` (checked against the
contract's `Problem.reasons` in `test/contract`); `Rejected(reasons)` is the `PASSWORD_REJECTED`
error. The caller passes the account's identifier variants (`Registry.Variants`). Lengths are code
points of the NFKC form; the password, variants and deny-list entries are compared as
`NFKC(fold(NFKC(s)))` with full case folding, and variants under 4 code points are ignored.
`ParseDenyList(io.Reader)` is pure; `loadPasswordPolicy` in `cmd/auth1` opens
`passwords.deny_list_file` for `config check` and `serve`, so a bad file fails start-up; `warnDenyList` warns of
one with under 3000 entries that the lengths allow.

Delivery (TDD-06 §5–§9): `internal/domain/message` holds the purposes of TDD-06 §7 as constants
(`message.SignInCode` …, each the default type without `auth.`) with their channel, secret and
variables; `message.NewTypes` applies `delivery.types`, checked by `loadMessageTypes` in
`cmd/auth1` after `Validate` (`internal/config` cannot import domain). Identifier types say their
`Channel()`. In `internal/app`, `MessageDelivery.Send(ctx, DeliveryRow) DeliveryOutcome` (sent,
dropped, retry, parked; the relay owns retries) and `DeliveryResolver` (TDD-06 §6) are the ports;
`Messages` builds the requests (`ChallengeCode`, `ChallengeLink`, `InvitationLink`, `Notice`) with references only (`IdentifierRef`, `ChallengeTargetRef`,
`SecretRef`, `LinkRef`) and exactly the purpose's variables, plain strings or integers, refusing
anything else with `ErrMessageInvalid`; a link goes only by email; never build a
`DeliveryRequest` by hand. `MessageDelivery` adapters always set a `DeliveryOutcome` result: the
zero value is none. `Notices.Send` writes a notice in the caller's transaction and returns a
`NoticeSkip` when it writes none. It chooses the recipient: an explicit `Notice.To` if current or
retired less than `retired_address_window` ago (no fallback); otherwise the verified email or, only
when the deployment has no email type, the first verified identifier by type name. With an email
type, notices go only by email, but for the two that `Notices.SendEach` may send to every address
(`Purpose.ToAll`, below). `internal/adapters/delivery/capture`
keeps the last 1000 messages resolved and serves `GET /dev/messages?to=`; `newDelivery` builds it
only in `development` and `serve` mounts it through `server.Options.Dev` at the root, outside the
contract. `test/contract` checks stored delivery bodies against `DeliveryRequest` with
`apitest.CheckSchema`.

Relay (TDD-06 §3.2, §3.3): `internal/worker/relay.Deliveries` sends delivery rows through
`app.DeliveryOutbox` (`postgres.DeliveryOutbox`). The claim is a lease: one short transaction
(`FOR UPDATE OF o SKIP LOCKED`) drops rows whose challenge is not open (`dropped: challenge
closed`) and notices older than 24 h, parks bodies that are not delivery requests, and sets
`attempts + 1` and `next_attempt_at = now() + lease` on the rest. `Send` runs outside any
transaction (G-4), and `Publish` / `Retry` (capped at the request's `deadline`) / `Park` apply only
while `attempts` and `next_attempt_at` are still what the claim set (`ClaimedDelivery.Lease`), else
`app.ErrClaimLost`. A dead relay's row is sent
again when its 30 s lease ends, with the same `request_id`. `relay.Backoff` is TDD-06 §3.1's (1 s
doubling to 5 min, ±20%); a retry at `outbox.max_attempts`, a parked outcome and the zero outcome
park. `Claim` returns an `app.DeliveryClaim`: the leased rows, how many rows it locked (the relay
claims again while that is all it asked for, so dropped rows never hold back due ones) and the rows
it parked for their body, which the relay logs. Each relay has 8 senders and claims only for idle
ones; it wakes on
`postgres.Listener` (a pgx connection of its own on `auth1_outbox`, reconnecting; with the
readiness probe's and the job leader's, `max_conns` + 3 per instance) and on `outbox.poll_interval`, and
records `auth1_outbox_age_seconds` / `auth1_outbox_parked` (destination `delivery`) every 15 s, from the partial indexes
`outbox_delivery_pending` and `outbox_parked` (migration `000003`). `serve` runs both in its
errgroup. The serve tests use `serveEnv` (development with `capture`, since they read
`/dev/messages`); `serveDeps.resolver` replaces the in-process resolver in tests.

Jobs (TDD-08 §7, TDD-02 §2.5): `internal/worker/jobs.Scheduler` (`jobs.New(Options)`, `Run`) runs
each `jobs.Job{Name, Lock, Every, Run}` (`Lock` above 0) only on the instance that leads its lock:
at start, then every `Every` (0: once, when first leading, retried with a growing wait until a run
succeeds, for bootstrap); a run is never overlapped by its own next one (missed ticks drop), is
cancelled when `Lead`, re-checked every `CheckEvery` (5 s) and bounded by it, says false or errs,
and records `auth1_job_last_success_timestamp{job_name=<Name>}` when it returns nil with the lead held.
The elector is `postgres.Leader`: session-level `pg_try_advisory_lock(postgres.JobLockClass,
<Lock>)` on one pgx connection of its own per instance (so `max_conns` + 3 connections); a failed
query (lost connection, ended ctx) or a held lock gone drops the connection and every lock, `Lead`
returns false with the error and reconnects at its next call; after `Close` it leads nothing. Adding a job: a
`Run func(ctx) error` that stays correct if two leaders briefly overlap (re-check under row locks,
`SKIP LOCKED`), a new lock id in `cmd/auth1/jobs.go` (ids are never reused),
and its entry in `newJobs`. `serveDeps.jobEvery` replaces every periodic job's interval in serve
tests (`fastJobs`, `startRegServerWith`); by default flow expiry runs at start and then every minute. The first job is `app.FlowExpiry` (`app.FlowExpiryJob = "flow-expiry"`, its metric
label and its system actor id): first `CloseExpiredChallenges` (by purpose, for the counter); then, per pending account whose `registration` or `invitation` flow
expired (`app.ExpiringFlows.ExpiredPending`, unlocked), one transaction locks the account, then the
flow (`LockExpired`), `Cancel`s it `expired`, applies `account.Expire` (identifiers retired, I-12;
`deleted`; nothing else erased), emits `account.registration_expired` and audits
`registration.expire`; then `CloseExpired` closes the other expired
flows. The first and the last are `SKIP LOCKED` statements without the account lock, moving no version. A
store failure (UNAVAILABLE, ended ctx) ends the pass; a skip is exactly `errSkip`, so a rollback
failure joined to it is reported.

Metrics and alerts (TDD-08 §5.2, §5.4): "What counts" in §5.2 is the rule for each outcome. Use cases
count through `app.Metrics` (`internal/adapters/metrics`, built by `newOutcomes`; `fakes.NewMetrics`,
`wantCounted` in tests): inside a transaction always with `app.AfterCommit(ctx, fn)`, which runs `fn`
after `COMMIT`, with a context outside the transaction, and drops it on a rollback, to a savepoint too; after `Do` directly. A challenge is
closed through `Challenges.consume` / `exhaust` / `expire` and an OTP tried with `Challenges.tryOTP`,
which count, not `Flows.CloseChallenge` (but for a resume code never sent, which counts nothing); the
challenges past their expiry that close with their flow are counted by `postgres.Flows` itself; a refused TOTP or recovery code through
`SecondFactor.FailCode`; a sign-in's refusal by the deferred `SignIn.countRefusal`, set once the client
is known and the per-IP limits have passed. Every counter starts with all its series at 0: the adapter's
own, the others in `startCounters` (`cmd/auth1/metrics.go`), where a new counter or label value goes;
an unknown client or value makes no series, and an unknown value panics in the fake. `internal/worker/stats` reads `auth1_expired_flow_age_seconds`
and `auth1_dependency_up{dependency}` (the readiness checks, by `health.Checker.Check`) on every replica; the
gauges read from the database keep their last value in an outage, so an alert on one needs `Auth1PostgresDown` beside it. The label of a job is `job_name` (`job` is the scrape's). `TestMetricsComplete`
(`cmd/auth1`) scrapes a fresh start and traffic for the whole catalogue. `deploy/prometheus` has the
rules; a new alert needs its row in §5.4, a runbook file named in §6 and a firing and a silent case in
`tests/`, and a new periodic job its name in both job alerts (`test/deploy/alerts_test.go`).

Rate limits (TDD-07 §1, §2, §8): `app.RateLimiter` (`Hit`) is the sliding-window port and
`app.RateLimits` the helper use cases call: `CheckIP(ctx, rule, ip)` (keyed by `app.IPKey`: IPv4
whole, IPv6 by /64) or `Check(ctx, rule, key)` for L-15's client id; it returns a `RATE_LIMITED`
`*domain.Error` with `RetryAfter`, and nil when allowed or when the limiter errs (fail open). The
rules are `app.Rule` constants named after their `rate_limits` keys; `newRateLimits` in
`cmd/auth1/ratelimit.go` builds them. `internal/adapters/redis` is the adapter: one Lua script per
hit at `<redis.prefix>rl:<rule>:<key>`, over TLS unless `redis.tls` is `mesh` or, when empty, the
environment is `development` (`config.LinkTLS`, also `telemetry.otlp_tls`), scored by `app.Clock`, refused hits not counted, every call
bounded at 100 ms with no retries; it records `auth1_rate_limited_total{rule}` and
`auth1_rate_limiter_errors_total`. `serve` registers `redis` as a non-critical readiness check.
The client IP comes from `internal/http/clientip` (`Resolver` over `http.trusted_proxies`, its
middleware installed by the router for every request via `server.Options.ClientIP`; read it with
`clientip.From(ctx)` and pass it into commands; never log it). L-1 is `middleware.RateLimit`, in
`server.Options.APIMiddleware`, which runs on the API routes and every 404 (not the probes or
`/dev`); `gen.ServiceRoute(basePath)` exempts service operations. Tests use
`fakes.NewRateLimiter` (counts, no window; `Fail(err)`) and
`internal/testing/redistest` (`Addr` with a per-test `Prefix`, needing `redistest.Main` in
`TestMain`; `NewServer` with `Stop`/`Start`, which does not). The Docker gate and the restart proxy
of pgtest and redistest live in `internal/testing/dockertest`.

SMS budget (L-13, TDD-07 §6): `app.SMSBudget` (`postgres.SMSBudget` on `sms_budget`, one row an hour)
has `Take`, in the transaction that writes the message, and `Left`, which locks nothing. Only
`Challenges.SendBatch` and `Notices` call `Take`, and both need the budget. **It is the last lock of a
transaction** (G-5): after it `GetForUpdate` and `SendCounts` return `ErrLockOrder`, so send notices
after every message of a challenge. Over budget a send is `app.ErrSMSBudgetSpent` (`UNAVAILABLE`,
`RetryAfter` to the next hour): test a refused send with `refusedSend(err)`, never by its codes alone,
and roll the step back, registration and `Accept` included. A notice is skipped (`NoticeOverBudget`)
and the caller's audit gets `notice_skipped` or `recovery_code_notice_skipped`. The notice of a used
recovery code is `SecondFactor.NotifyUsed(ctx, a, passed)`, called after the operation's own sends:
`Reauthentication.Do` and `SignIn.Complete` do it; any other caller of `Verify` must. An operation that
replaces or erases the codes calls `Reauthenticated.NotifyUsed` before its own notice, so that the last
message is not about codes that are gone (`Do` then sends none). What sends an SMS
without telling whether an account exists (`RequestOTP`, `RequestResume`) calls
`Challenges.SMSAvailable` before any lookup; a budget spent after that answers the usual `202`, audited
`skipped: sms_budget`. The delivery relay records `auth1_sms_sent_total` and
`auth1_sms_budget_remaining` / `auth1_sms_budget_limit`. Tests: `mfaEnv.leaveSMS(t, n)` and `e.sms.stale`
(`internal/app/smsbudget_pg_test.go`), `fakes.NewSMSBudget(n)`. `cmd/auth1/limits_test.go` reaches every limit
L-1…L-15 at its default through the API (`limitServer.post` with a client address of its own; a new
limit goes there), and `overload_test.go` has T-36 and R-5.

Bot defence (TDD-07 §9): `app.BotDefence.Allow(ctx, BotCheck)`, whose only adapter is
`botdefence.AllowAll`; `checkBot` runs in registration start, `RequestResume`, `Recovery.Request` and
`RequestOTP` after their first per-IP limits and before any lookup; a refusal is an audited
`RATE_LIMITED`. `BotCheck` never carries the identifier. Tests use `fakes.BotDefence` (`Refuse`).

Registration (TDD-02 §2.4, §3): `app.Challenges` (`NewChallenges` refuses unusable
`ChallengeRules`) opens a `verify_identifier` challenge (`OpenVerification`: an OTP stored as
`MAC.OTP`, or a link token stored as its SHA-256) and sends it (`Send`: `SendCounts` takes the
address lock, then the L-9 cooldown through `ExhaustedSince` and L-7, `RecordSend`, then
`Messages`; a refusal is `RESEND_TOO_SOON` or `RATE_LIMITED` and writes nothing). Its
`ResendRules` are the per-challenge resend rules. `app.Registration` (`NewRegistration` refuses a
missing dependency) has one method per step (`Start`, `VerifyCode`, `Resend`, `ConfirmLink`), each
one `UnitOfWork.Do` after its per-IP limits (L-4, L-8, L-12) and, for `Start`, after hashing. A
step whose writes must stand although it answers an error (a wrong or last code,
`IDENTIFIER_TAKEN` after consuming) commits and returns the answer after `Do`; a refused resend
rolls back. At `Start` a send refused by L-7 or L-9 is skipped: the challenge stays open, unsent,
for a resend, and the success audit lists `unsent_types`. Refusals are audited outside the
transaction with their code (and the flow id and kind once the flow is found), never a value; an
audit entry that cannot be written is logged; per-IP refusals and failures are not audited: `refusal(err)`
(`internal/app/refusal.go`) tells the two apart, and `app.ErrStoreUnavailable` (no connection in time)
and `app.ErrOverloaded` are failures though they are `UNAVAILABLE` `*domain.Error`s. The problem writer
logs the first with its cause.
A flow, account or identifier gone under the lock is the same `CHALLENGE_CLOSED`. Command secrets
are `flow.Secret`. Event data types live in `internal/app/events.go` (`AccountActor` builds the
actor). `handlers.NewAPI` takes the registration (nil keeps its operations at 501);
`cmd/auth1/registration.go` builds it. API tests in `cmd/auth1/registration_test.go` run `serve`
(`startServeConfig`, phones under +44 allowed; `regServer.metrics` is the metrics URL) with the
real resolver; `linkToken(t, msg)` takes the token from a captured link.

Resume (TDD-02 §4): `Flows.Resumable` (open registration and invitation flows whose account holds
a current identifier with the value) and `Flows.ResumeCandidates` (open `resume` challenges by
code to the value whose flows are open) lock nothing, take a limit, return newest first and see a
flow past `expires_at` as closed. `Registration.lockAll` locks several flows in G-5 order: their
accounts by id, then the flows by id, then each flow's challenges; a flow or account gone is left
out. `RequestResume` (always nil but what is refused before any lookup, an unknown client, a foreign
`Origin`, bot defence or a spent SMS budget, and a store failure; after the client check, L-14, then L-8) reuses
each flow's open resume challenge or opens one, sends them with `Challenges.SendBatch` (one check
of L-9 and L-7 for the batch, then sends newest first while the long window has room; an empty
batch still takes the address lock but is never refused), and closes the challenges it opened but
could not send. `VerifyResume` (L-12) computes the code's MAC for 3 slots and counts the try on
every live candidate; a candidate on an account at L-11 (`account.FactorLimit`,
`Accounts.FailFactor`, from `rate_limits.factor_failures`) or whose identifier is no longer
current cannot match. It consumes the newest match and replaces the handle (`resumeFlow`, shared
with `ConfirmLink` for resume links, which also audit as `registration.resume`); no match is
`FailFactor` on each candidate's account and the same `CODE_INVALID` without `attempts_left`. Tests run on PostgreSQL
(`internal/app/resume_*_pg_test.go`, `cmd/auth1/resume_test.go`).

Sign-in (TDD-02 §5.1, §5.3, TDD-07 §4): `app.SignIn` (`NewSignIn` refuses a missing dependency
or a lifetime not above 0; `cmd/auth1/signin.go` builds it) has `Password` (`POST /v1/sessions`)
and `Complete`. `Password` checks the client, the type and L-2, then, outside any transaction,
finds the verified identifier (a miss or a value that does not normalise is `VerifyDummy` and
`INVALID_CREDENTIALS`), picks the bucket, refuses a delayed one (`SIGN_IN_DELAYED`), verifies,
decides SDD §8.1 and the roles, and rehashes. A wrong password is `SignInThrottles.Fail` in
a transaction that locks no account, then its audit. The success transaction locks the account and
decides again on the identifier, the password's `changed_at` (a concurrent rehash keeps it), the
status, the roles and the TOTP read under the lock; it resets the bucket, writes `Accounts.RehashPassword` (compare-and-swap, keeps
`changed_at`), then opens a `sign_in` flow (`MFA_REQUIRED`, `MFA_ENROLMENT_REQUIRED`: an
`app.StepCode`, not a `domain.Code`) or calls `Complete` with no flow. `Complete` (for WP-53 and
WP-54, inside their transaction under the account and flow locks) refuses a flow that is not the
account's `sign_in` on the client (`app.ErrCompletionMismatch`) and a session without `mfa` where
I-16 needs one (`app.ErrMFANotPassed`), completes the flow, ends the session of the request's
refresh cookie (`Completion.RefreshCookie`, `replaced`; the same account's and client's only, by the final request alone), creates the session and its
refresh token, issues the token through `app.AccessIssuer` (`tokens.Issuer.Issue`; `app` cannot
import `tokens`), audits `sign_in` and sends the new-sign-in notice. `app.SignInThrottles`
(`postgres.SignInThrottles`, `sign_in_throttles`): `Delay` and `KnownDevice` lock nothing, `Fail`
needs a transaction but no account lock, `Reset` / `ResetAll` the account lock; the delay rule is
`account.ThrottlePolicy.Delay`, the buckets `account.UntrustedBucket` and `account.DeviceBucket`.
The device cookie is `app.DeviceCookies` over `app.DeviceMAC` (`crypto.DeviceMAC`, keyed by
`encryption.device_cookie_key_file`, `keys.device`); native clients get none and use `untrusted`.
`signIn` takes the cookie and `User-Agent` as declared parameters; the handler writes both
`Set-Cookie`s itself (`signInTokens`). API tests in `cmd/auth1/signin_test.go` use
`startSignInServer` (the `secure` client with `mfa: required`, a Redis of its own, the notice on)
and `account`, which activates a registered account and grants `user` in SQL until WP-54.

OTP sign-in (TDD-02 §5.2, SDD D-17): `app.SignIn` also has `RequestOTP` (`POST /v1/sessions/otp`) and
`VerifyOTP` (`/otp/verify`), in `internal/app/signin_otp.go`, for clients whose `SignInClient.OTP`
(the `otp_channel`, set only when `otp` is in `first_factors`) is the identifier type's `Channel()`;
others are `VALIDATION_FAILED` before any lookup. After L-2, L-8, bot defence (all `429`) and, by
SMS, the budget (`503`) `RequestOTP` always answers a handle and now +
`otp.ttl`: what sends nothing (no such identifier, status, roles, L-7 or L-9) takes the address lock
all the same (`SendBatch` with none; a value that does not normalise takes no lock), writes nothing
but its audit (`sign_in.otp_request`, `skipped`;
one that cannot be written fails the request, as it does a hit)
and gives a handle that matches nothing. A new request ends no sign-in in progress. A hit opens a
`sign_in` flow at `StepFirstFactor` and `Challenges.OpenSignIn` in one transaction.
`VerifyOTP` answers one `CODE_INVALID` without `attempts_left` for whatever does not sign in, a foreign
`Origin` and a handle of another step included (never add a second answer there); the audit
(`sign_in.otp`) keeps the account and flow, and why in `failed` (`handle`, `client`, `step`, `origin`,
`code`, `closed`, `identifier`, `account`). Its tries count per challenge alone, never in L-10 or
L-11 (anyone can ask for a code), and the password throttle is neither read nor reset. A right code
passes the locked flow to `AfterFirstFactor` (`FirstFactorPassed.Flow`), which completes that flow or
moves it to `second_factor` or `enrolment` under a **new** handle with its `expires_at` kept; a
refusal there (`ACCOUNT_RESTRICTED`, `ROLE_NOT_PERMITTED`) rolls back, so the code stays usable.
`loadSignInCodes` in `cmd/auth1/signin.go` (for `config check` and `serve`) refuses an `otp` client
whose channel no sign-in type has, `config.Validate` an `otp.ttl` above `mfa.sign_in_flow_ttl`.
Tests: `internal/app/signin_otp_*_pg_test.go` (`newOTPEnv` over `newIdentifierEnv`: `ask`, `sent`,
`verify`, `passes`), `signin_flow_pg_test.go` and `cmd/auth1/signin_otp_test.go` (T-4;
`startOTPServer`, `withPhone`, `otpCode`, `shape` for answers that must be alike).

Second factor (TDD-03 §3, TDD-07 §3): `internal/domain/mfa` is RFC 6238 (`Step`, `Code`, `Match`:
exactly six ASCII digits, every step within the skew compared in constant time, the highest
match returned; `FuzzMatch`) and `NormaliseRecoveryCode`. `app.SecondFactor` (`NewSecondFactor`;
`newSecondFactor` in `cmd/auth1/signin.go` from `mfa.*` and `rate_limits.factor_failures`; also
for WP-54/60/61) has `Limited` (L-11, checked on an unlocked read and again under the lock),
`Verify` (in the caller's transaction under the account lock: `AcceptTOTPStep`, I-19, or
`UseRecoveryCode`, I-18; then `NotifyUsed`, SMS budget above), `Fail` and `Answer` (past
L-11, `Retry-After` is the rest of the window `Fail` reports in `Since`). A wrong code rolls the
verifying transaction back; `Fail` then counts `Accounts.FailFactor` (a transaction, no account
lock, no `version` move) and `Flows.FailAttempt` (one conditional statement; at
`mfa.attempts_per_flow` it cancels the flow `attempts`, erasing secrets; L-10).
`SignIn.SecondFactor` serves `POST /v1/sessions/mfa` (`completeSignIn`, which declares
`User-Agent`); under the locks it re-checks L-11 and `decide`s the sign-in before any code is
verified, so such a refusal is audited and nothing is used or counted. The handler refuses a
`second_factor` outside the `oneOf` with `422` itself. Tests:
`internal/app/secondfactor_env_pg_test.go` (`newMFAEnv`: real repositories, a fake clock,
`lockCounter`), `internal/app/signin_mfa_replicas_pg_test.go` (`replica` for R-3) and
`cmd/auth1/signin_mfa_test.go` (`totpCode`, `recoveryCodes`, `mfaHandle`, `complete`).

Completion and forced enrolment (TDD-02 §3, TDD-03 §3.4, §4.1): `SignIn.AfterFirstFactor`
(`FirstFactorPassed`, in the caller's transaction under its account lock) is the one second-step
decision: it first `decide`s (a refusal is its `answer` return, apart from `err`), then a `sign_in`
flow at `second_factor` or `enrolment`, or `Complete`; `Password` uses it. In these use cases a
refusal under the locks sets `answer` and returns `errRefused` (rolled back, no version move);
nothing recovers an answer from `Do`'s error, whose `UNAVAILABLE` is a failure and never audited.
`Registration.Complete` (`POST /v1/registrations/{flowId}/complete`) locks account, flow and challenges, refuses a non-pending account (`CHALLENGE_CLOSED`)
or pending types (`VERIFICATION_INCOMPLETE`) by rolling back, activates, grants the client's
`DefaultRoles`, completes the flow, emits `account.registered` (`app.Registered`), audits
`registration.complete` and calls `AfterFirstFactor` through `RegistrationDeps.SignIn`
(`SignInStepper`; tests that do not complete pass `noSignIn{}`). `config.Validate` refuses a
`self_registration` client without `default_roles`. `app.Enrolment` (`NewEnrolment`;
`newEnrolment` in `cmd/auth1/enrolment.go`, mounted with `(*handlers.API).WithEnrolment`) has
`Start` (a `sign_in` flow at `enrolment`, re-checked under the flow lock; `mfa.NewSecret` drawn before the transaction;
`Accounts.StartTOTP` seals it; the URI from `mfa.URI` with `mfa.totp.label`: the verified email,
the display name or none) and `Confirm` (L-12, L-11, recovery codes drawn and MACed before the
transaction; under the account and flow locks: L-11, `decide`, `mfa.Match` on the unconfirmed
secret (none is `CHALLENGE_CLOSED`, not counted), `ConfirmTOTP` at the step (I-19), `ReplaceRecoveryCodes`, the `notice_mfa_changed`
notice (`change: enrolled`), `account.mfa_enrolled` (`app.MFAEnrolled`, `via: sign_in`), audit
`mfa.enrol`, then `SignIn.Complete` with `amr` the flow's first factor, `otp`, `mfa` and the locked flow's state). A wrong code rolls back and
counts through `SecondFactor.Fail`; no session exists before a confirmed factor (I-16).
`TOTPSetup`, `Enrolled` and the commands print without secrets. `completeRegistration` and
`confirmEnrolment` declare no `User-Agent`, so those sessions have none (`CompleteRegistration`
has no such field). Tests:
`internal/app/registration_complete_pg_test.go` (`newCompleteEnv`), `enrolment_pg_test.go` and
`enrolment_confirm_pg_test.go` (`newEnrolEnv`), `cmd/auth1/enrolment_test.go` (`registerOn`,
`enrol`, `codeFor`); `signInServer.account` completes the registration on `web` through the API,
so each account starts with one session.

Service callers (TDD-05 §1, §3): `internal/http/middleware/caller.Resolver` is in
`server.Options.APIMiddleware` after `middleware.RateLimit`. It finds the operation before dispatch
with `gen.Match(basePath)` (by route pattern; `gen.ServiceRoute` is built on it; the schemes are
`gen.SchemeWorkload` and `gen.SchemeServiceToken`) and passes every operation that is not a
service one through. For a service operation it resolves the caller by the credentials both
`service_auth.mode` and the operation's security accept: a configured workload identity wins; in
mode `both` an unconfigured one yields to a valid service token; none gives `401 TOKEN_INVALID`
(an unset mode, development only, accepts none). It then checks `x-auth1-scope` (`403
CALLER_NOT_ALLOWED`: `auth1_service_calls_denied_total{caller,scope}`, with `caller="unknown"` for
a workload identity not in `service_auth.callers`; an `auth_audit` row `service_call_denied`
written outside any transaction; a log line with only the request id, route pattern and decision;
a failed audit write is logged and the call still refused), then `Auth1-Actor` (one value, 1–128
of `\x20-\x7E`, else `422 VALIDATION_FAILED`). Handlers read `caller.From(ctx)` (a copy), never
headers. Identity headers count only when the TCP peer (`RemoteAddr`, not `clientip`) is in
`trusted_sidecar_cidrs` (an IPv4-mapped range counts as the IPv4 range); XFCC gives the first
`URI` of its only element (`xfccURI`, fuzzed); `peer_cert` reads `r.TLS.VerifiedChains`, though
nothing terminates TLS yet. Service tokens go through `caller.TokenVerifier` (client credentials, below).
`caller.New` refuses missing dependencies and a header-sourced mesh mode with no header name.
`loadServiceAuth` in `cmd/auth1/serviceauth.go` maps the config for `config check` and `serve`,
refusing a sidecar entry that is not a CIDR, an empty or repeated caller identity and (with client
credentials) a service client without a caller entry; `serve` warns
for a sidecar range beyond loopback, for service tokens with no verifier and for `peer_cert`.

Client credentials (TDD-05 §2): `POST /v1/oauth/token` is `clientcreds.Service.Issue`
(`internal/app/clientcreds`), mounted with `(*handlers.API).WithClientCredentials` (none: `404`)
by `newClientCredentials` in `cmd/auth1/clientcredentials.go` when `service_auth.mode` accepts
client credentials. It checks the form, then the assertion in TDD-05 §2's order (header before any
key lookup, signature before aud, times and `jti`, scope before the replay insert), and answers
RFC 6749 JSON, never problem details: every assertion failure is the same `401 invalid_client`
(`clientcreds.Error.Reason` is for logs and tests only); keys that cannot be had, a store failure
or no signing key go to the problem writer as `503`. A client's scopes are its `service_auth.callers`
entry with `identity` = the client id (`loadServiceAuth` refuses a client without one).
`app.ClientKeys` is `clientkeys.Store` (`loadClientKeys`, for `config check` and `serve`; `Run`
re-reads `jwks_file` every 30 s; `jwks_uri` is fetched on demand outside any transaction, cached
10 min, refetched at most once a minute per client, a waiting caller giving up with its context, and
logged without the URI; `Parse` reports the keys it skips, which the store warns of;
`serveDeps.jwksClient` replaces its HTTP client in tests). `postgres.ClientAssertions.Record` (`client_assertions`, until `exp` + 30 s) is the one
statement that decides a replay. The token is `tokens.Issuer.IssueService` (`typ: at+jwt`, `aud` the
service audience, `sub` = `client_id`, `scope`), signed before the `jti` is recorded so a signing
failure leaves the assertion usable; `tokens.Validator.ValidateService` fills
`caller.TokenVerifier` (`serviceTokens`) and accepts only that audience and exact claim set, while
`Validate` refuses a service token, so neither kind passes for the other (`config.Validate` keeps
the service audience apart from user tokens'). L-15 counts a client once its assertion
has verified, before the `jti` is recorded; past it `clientcreds.Error.RetryAfter` is set and the answer
is `429` with `Retry-After` and `invalid_client`. The purge job
deletes expired `client_assertions`. Tests mint assertions with `internal/testing/assertiontest`
(`NewClient(t, id, "RS256"|"ES256")`, `JWKS`, `Public`, `Mint` with `Claims`, `Header`, `SignedBy`,
`Unsigned`, `HMAC`); `startCCServer` in `cmd/auth1` runs `serve` with a client.

Idempotency (TDD-05 §4, I-9): `gen.Operation.Idempotent` marks the operations taking
`Idempotency-Key` (routegen refuses it on one that is not a service operation), and
`gen.IdempotentRoute` matches them. `internal/http/middleware/idempotency.New` (refusing a
missing `Match`, `Problems` or `MAC`) is in `server.Options.APIMiddleware` after `caller.Resolver`: it
checks the key (one value, 1–255 of `\x21-\x7E`, else `422`), MACs `method ‖ 0x00 ‖ escaped path ‖ 0x00 ‖ JCS(body)` (`RequestHash` over `app.RequestMAC`,
`github.com/gowebpki/jcs`; a body that is not I-JSON is `422`) and keeps an
`app.IdempotencyRequest` (caller `<kind>:<id>`; it prints, logs and marshals without the key) for
`idempotency.From`; it opens no transaction. A use case opts in by calling
`app.Idempotency.Run(ctx, req, op, render)` outside any transaction, around its transactional part
(its own `Do` inside `op` joins). `Run` refuses a request without caller, key or hash; `Claim`
must be the transaction's first lock (else `ErrLockOrder`) and waits for a concurrent holder at
most 5 s (then `503`); a stored row replays or is `IDEMPOTENCY_KEY_REUSED`. Otherwise `op` runs
under `app.Savepoints` (`postgres.UnitOfWork.Savepoint`, which restores the lock and event records
when `op` errs, so a refused operation moves no version; a failed rollback matches
`app.ErrSavepointRollback`) and `render(opErr)` returns the response and an error. A 2xx for a
success commits with `op`'s effects, a 4xx for a refusal commits only the response; anything else
(5xx, 429, a status not matching `op`'s result, a body over `app.MaxStoredBody`, a render error)
stores nothing. Handlers render with `idempotency.Render` (a strict response's `Visit…` method;
only status, `Content-Type` and body are kept) or `RenderError` (which neither writes nor logs an
unexpected error), always send what `Run` returns with `idempotency.Write` (strict handlers return
an `idempotency.Response` wrapped in a one-method type for the operation), and write `Run`'s error
with the problem writer. `postgres.IdempotencyKeys` seals `{content_type, body}` in `response`
(`bytea`, migration `000004`); rows older than `retention.idempotency_keys` are claimed again.
Refusal audits stay after `Run`, outside the transaction. `test/idempotency` runs it end to end
behind a test-only handler (T-26).

Resolver (TDD-06 §5, §6): `app.Resolver` (`NewResolver` refuses a missing store, audit or logger,
or a `RetiredWindow` not above 0) applies the rules to the delivery row its request id names:
a reference resolves only if the row carries it (its recipient or a string variable), and only
while open; a notice (request id = row id) alone reaches an identifier retired within
`delivery.retired_address_window`. A link is the flow's client's `link_base_url` + `/verify`
(`verify_identifier`, `resume`, `email_change_old`/`_new`), `/reset` (`reset_link`) or
`/invitation` (`invitation`) + `#token=`; any other purpose or client is omitted. `Resolve` is the
in-process `app.DeliveryResolver` of the capture adapter (no type check, audit or count; a store
failure is `ErrResolverUnavailable`); `Hook` serves `POST /v1/hooks/delivery/resolve`
(`(*handlers.API).WithResolver`, mounted by `serve` beside `newDelivery`, built in
`cmd/auth1/resolver.go`): a `type` other than the row's resolves nothing, the answer is
`ok`/`partial`/`denied` (`auth1_resolver_requests_total{result}`, recorded by the handler, which
also refuses references outside the contract with `422`), and each call is audited
`delivery.resolve` with the request id and counts, never a value. The store is
`postgres.DeliveryReferences` (`app.ResolverStore`): one statement per value, no lock, no write
(I-15), times from `now()`; the row is found through the unique index `outbox_delivery_request`
on `body->>'request_id'` (migration `000005`), so a request id names one delivery row. Tests:
`internal/app/resolver_pg_test.go` (T-12, T-23 by snapshotting the tables) and
`cmd/auth1/resolver_test.go` (`withResolverCallers`, `regServer.hook`, `sentOf` reads a captured
message's outbox row).

Direct adapter (TDD-06 §8.2): `internal/adapters/delivery/direct.Adapter` (`direct.New`, refusing a
missing resolver, templates or logger) resolves `DeliveryRequest.References()` in one call (an
error retries, an omitted reference drops), renders `Substitute`d variables and sends by the
channel's `direct.Transport`; no transport, no template or a failed template parks. Every
`Reason` is a fixed text (with a stage and status at most), never a resolved value or a server's
reply. `LoadTemplates(fs, defaultLocale)` parses `<type>/<locale>/{subject.txt, body.txt,
body.html | sms.txt}` once (`missingkey=error`, `html/template` for `body.html`; dot names
skipped; a partial email set, an unknown file or a parse error refused); `Render` falls back to
the default locale and refuses a subject that is not one line; `Rendered` prints without its
text, and `Mail`, `SMS` and their options without the password, the token or the URL's path and query. `Mail` (`NewMail`) is SMTP with TLS 1.2+: port 465 implicit TLS, any other STARTTLS,
required (nothing after EHLO otherwise); 4xx, network or TLS failures retry, 5xx parks, and a send
its context ends (or the connection deadline taken from it) is a retry `smtp: timed out`; the
`Message-ID` comes from the request id. `SMS` (`NewSMS`) POSTs `{to, text, sender}` with a bearer
token and `Idempotency-Key: <request_id>`, follows no redirect; 2xx sent, 408/429/5xx retry, else
parked. `loadDirect` in `cmd/auth1/direct.go` (for `config check` and `serve`) loads the templates
and secret files and refuses a channel in use without its transport (a phone type with empty
`calling_codes` needs none, but uses a configured gateway and is warned of without one, since
phones verified before are still told of a support change); it warns once per type with no
default-locale template (notices by email alone when email is in use, the `ToAll` ones by SMS too).
`config check` prints the warnings to stderr without failing. `config.Validate` checks `smtp.port`, `smtp.from`,
`username`/`password_file` together and `sms.url` (https outside development).
`serveDeps.smtpRootCAs` trusts a test server; `internal/testing/smtptest` is an in-process SMTP
server (STARTTLS, implicit or none, AUTH PLAIN, scripted `Reply`, `Hang`). The example templates
are `testdata/example/templates` (`TestExampleTemplatesComplete`); `cmd/auth1/direct_test.go`
runs `serve` end to end (`directEnv`, `captureStdout` for the logs).

Notification adapter (TDD-06 §8.1): `internal/adapters/delivery/notification.Adapter`
(`notification.New`, refusing a URL that is not absolute http or https or holds user information)
POSTs the row's `DeliveryRequest` plus `resolver: "auth1"`, references only (it never resolves:
the notification service calls the resolver hook), with `Content-Type: application/json`,
`Idempotency-Key: <request_id>`, `User-Agent: auth1/<version>` and the stored `traceparent`
(`app.DeliveryRequest.Traceparent`, kept by the claim) when there is one that is a valid header
value (the body carries it either way). Authentication is the
mesh's (`workload`): no token, and plain http to a sidecar is allowed in every environment. One
send, bounded by its context and `DefaultTimeout` (10 s; `Options.Timeout`), no redirect followed,
the answer read up to 64 KiB and discarded: the status decides. A 2xx is sent, or retried when its
body is cut off; 408, 429, 5xx, a network or TLS failure or a send the context or timeout ends
(`notification: timed out`) retry; any other status, 409 and 3xx included, parks, as does a
request id that is not visible ASCII (before sending). Reasons are fixed texts with the status or
the failure's class (`failure`: dns, refused, reset, tls certificate, tls) at most; `Options` and the adapter print the URL as scheme and host
alone. `newDelivery` builds it, so `serve` accepts `adapter: notification` in every environment;
`config.Validate` checks `delivery.notification.request_url` only for that adapter, and
`warnResolverCallers` (logged by `serve`, printed by `config check`) warns when `service_auth.mode`
is unset or no `service_auth.callers` entry has the hook's scope (`resolveScope`, from
`gen.Operations`; the example has one). Tests:
`internal/adapters/delivery/notification` (httptest) and `cmd/auth1/notification_test.go`
(`TestServeNotificationAdapter`: `newNotificationStub`, 202 / 409 / 503 end to end).

Events (TDD-06 §3.1, §4): `app.EventTypes` / `app.EventDataVersion` are the catalogue of the 14
types (`test/contract` keeps it equal to `api/asyncapi.yaml`'s messages). `postgres.EventOutbox`
(`app.EventOutbox`) claims as a lease, like the delivery outbox: the §3.1 query (no earlier
unpublished event of the account, leased or parked) with `FOR UPDATE OF o SKIP LOCKED`, then
`attempts + 1` and `next_attempt_at` = the lease end, which the claim returns as `Lease`; outcomes
are fenced on both (`app.ErrClaimLost`), for deliveries too, so an operator's retry, which resets
`attempts`, cannot let a stale claim through. `internal/adapters/amqp`: `Envelope` is the CloudEvent (`time` is
`created_at`, microseconds, UTC); `Publisher` (`app.EventPublisher`) reads `amqp.url_file` (amqps
outside development; the URL never in an error), declares `events.exchange` (topic, durable),
publishes with confirms (`app.ErrBrokerUnavailable`, `app.ErrPublishRejected`) and reconnects
itself (1 s to 30 s); `connection.blocked` makes it report no connection, `publish_timeout` bounds
the send too (a send still blocked closes the socket), and connections close with a deadline.
`relay.Events` claims nothing while `Connected()` is false; `ErrBrokerUnavailable` (connection
lost, no confirm in time) is `EventOutbox.Defer`, which gives the attempt back, so it never parks;
a nack retries and parks at `max_attempts`; an unknown type or unpublishable data parks at once.
Both relays run `relay.leaseLoop` (claim for idle workers, wake, poll, gauges). `serve` runs both (the
publisher stops after the relay), registers `broker` as a non-critical readiness check, and in
development turns the relay off, with a warning, when `amqp.url_file` is empty (the example's
is). `auth1 outbox list --parked | retry <id> | skip <id> --actor <name>` is `ops.Outbox` over
`postgres.ParkedOutbox` (only parked rows, else `app.ErrNotParked`), audited as the operator. Tests
validate bodies with `internal/testing/eventtest` (`New(t).Check(t, body)`) and use
`internal/testing/rabbitmqtest` (`URL`, `Exchange` per test, `Consume`, `NewServer` with
`Stop`/`Start`); a package using both containers has `TestMain` call
`os.Exit(pgtest.Run(func() int { return rabbitmqtest.Run(m.Run) }))`. `fakes.NewEventPublisher`
records, fails (`FailNext`), disconnects and blocks (a blocked call whose context ends is
`ErrBrokerUnavailable`). `rabbitmqtest.Server` also has `Pause`/`Resume` (a broker that stops
reading, through `dockertest.Proxy.Pause`) and `Alarm` (a memory alarm); `outbox.*` is validated
(`publish_timeout` at most 20 s).

Recovery (TDD-02 §6, SDD D-10): `app.Recovery` (`NewRecovery` refuses a missing dependency, a
`Via` that is not a registry type of the email channel, a `FlowTTL` or `AccountLimit` not above 0
and a `Challenges` whose `LinkTTL` is not `FlowTTL`; `newRecovery` in `cmd/auth1/recovery.go`,
mounted with `(*handlers.API).WithRecovery`, nil: `501`) has `Request`, `Start` and `Complete`.
`loadRecovery` (for `config check` and `serve`) refuses a `recovery.via` that is not a configured
email-channel type, and with no email-channel type at all turns the reset off (a warning; its
operations answer `501`). `Clients` holds only clients with a `link_base_url`. Its `Challenges`
has `LinkTTL` = `links.reset_ttl` (the flow's lifetime too): `OpenResetLink` (`reset_link`,
`auth.password_reset_link`) and `OpenResetStepUp` (`reset_step_up`, `auth.password_reset_code`).
`Request` answers nil (202) whatever the account state: after the client check, L-5, L-8 and
bot defence (`RATE_LIMITED`), a
value that does not normalise answers at once, and one with no verified identifier takes the
address lock (`SendBatch` with no challenges) unaudited; under the account lock, a status that
may not reset, an identifier no longer current and verified, L-6 (`Flows.CountOpened`) or a send
refused by L-7/L-9 rolls back after taking the address lock, sends nothing and is audited
`password_reset.request` with `skipped` (`status`, `identifier`, `account_limit`, `send_limit`).
`Start` (L-12) decides the proof under the account lock (`decide`): `totp` for a confirmed TOTP
factor, else `sms` with `recovery.sms_step_up` and a verified phone (sends the code unless one is
open; L-8; `identifier.MaskPhone`), else `none`, and stores `PasswordResetState{Started, Proof}`;
it is repeatable. `Complete` checks L-12, the token's flow (`flowId`, started), the proof fields
(`VALIDATION_FAILED`, uncounted), L-11, the policy and the hash before any transaction (G-4); an
SMS code is checked in a transaction of its own (`verifySMS`: a wrong try commits, I-4, then
`SecondFactor.Fail`; a try that goes past L-11 answers `RATE_LIMITED`; a step-up consumed already
passes); the change transaction locks the account, `Throttles.ResetAll`, the flow and challenges,
decides the proof again (a different one is `CHALLENGE_CLOSED`), verifies TOTP or a recovery code
through `SecondFactor.Verify` (a wrong one rolls it all back, then `Fail`), consumes the link,
completes the flow, `SetPassword`, `RevokeAll(password_reset)`, the `notice_password_changed`
notice (`how: reset`; a `NoticeSkip` goes into the audit as `notice_skipped`),
`account.password_reset` (`app.PasswordReset`, `second_factor` an `app.ResetFactor` from
`resetFactor`) and the audit; status and TOTP factor are untouched. Every miss is the same
`CHALLENGE_CLOSED`. Tests: `internal/app/recovery_*_pg_test.go` (`newRecoveryEnv` over
`newMFAEnv`, `withStepUp`, `recoveryHasher`) and `cmd/auth1/recovery_test.go` (T-5, T-38, L-6).

Directory (TDD-05 §5, SDD D-14): `app.Directory` (`NewDirectory` refuses a missing store,
registry, audit or logger; `newDirectory` in `cmd/auth1/directory.go`, mounted with
`(*handlers.API).WithDirectory`) serves `batchGetAccounts`, `searchAccounts` and `listAccounts`.
Handlers check the body against the contract (`422` naming the field) and copy `caller.From` into
an `app.ServiceCaller` (`app` cannot import `caller`). Values are read only when the caller
`Has(app.ScopeDirectoryIdentifiers)`: `DirectoryQuery.Values` false means the store neither selects
nor opens `identifiers.value`; the use case then sets each record's `Identifiers` to nil (and with
values, to a non-nil list), so the answer has an `identifiers` key exactly when values were read.
Search normalises with the registry (`IDENTIFIER_NOT_ALLOWED`, for a type not configured or a value
that does not normalise, answers `accounts: []`, store not called; any other error fails the call) and finds by blind index among verified,
current identifiers. Deleted accounts appear only with `include_deleted`, whatever `statuses` says.
List is keyset on `accounts.id` (`limit + 1` read); the cursor (`app.EncodeCursor` /
`DecodeCursor`) is unpadded base64url of `{last_id, filter_hash}`, `ListFilter.Hash` a
length-prefixed, domain-separated SHA-256 of the sorted filters (`limit` is not a filter), and only
the exact string `EncodeCursor` gives for those filters is accepted (else `VALIDATION_FAILED` on
`cursor`). `postgres.Directory` reads each call in one `SELECT`; it opens no transaction and takes no lock.
Every call that reaches the use case writes one `auth_audit` row (`directory_batch_get`,
`directory_search`, `directory_list`; actor `service`, the caller id, `on_behalf`; `details` counts
and `values` only, or `{"code": …}` for a failure: `VALIDATION_FAILED` for a refused cursor or a
limit below 1, written before any read, `UNAVAILABLE` for a failed read), before the answer. An
entry that cannot be written is logged (`audit write failed`); it fails a call that would have
succeeded or been refused `503` with no records, while a failed read still answers its own error. Records
print, log and marshal without display name or values. Tests: `internal/app/directory_test.go`
(fake store), `internal/adapters/postgres/directory_test.go` (`directoryDB`, an `Open` counter),
`cmd/auth1/directory_test.go` (`startDirServer` with mesh callers `dirFull`, `dirPlain`, `dirNone`;
`directory(t, api, identity, op, body)`, `"Bearer <token>"` for a service token).

Refresh and browser transport (TDD-04 §3, §4): `app.Refresh` (`NewRefresh` refuses a missing
dependency, a `Grace` outside (0, `app.MaxRefreshReuseGrace`] and an `IdleTTL` not above 0;
`newRefresh` in `cmd/auth1/refresh.go`, mounted with `(*handlers.API).WithRefresh`) serves
`POST /v1/sessions/refresh` in one transaction that locks only the session (`FindToken`) and reads
the account and roles without a lock, so G-5 holds and nothing moves the account's version (a
per-session revocation emits no event). The session's client must still be configured and the
token come by its transport (`RefreshByCookie` / `RefreshByBody`; a mismatch is `SESSION_INVALID`),
and a cookie client's `Origin` must be one of its own origins (`ORIGIN_NOT_ALLOWED`); neither
revokes. A deleted account or an empty role intersection revokes (`account_deleted`,
`roles_removed`, audit `session.revoke`); a current token `Rotate`s (I-3); a rotated one in the
window (`Token.InGrace`, the database's judgement, never the app clock: R-3) answers
`Sessions.Successor` again with a new access token; anything else is reuse (revoke
`refresh_reuse`, audit `refresh_reuse`, `SESSION_INVALID`). Revoking refusals commit, then answer;
`postgres.ErrSuccessorChain` is a fault (503), not reuse. Tokens are full or restricted from the
status read now (T-8). `app.SuccessorErasure` is the job `successor-erasure` (lock 2, every 30 s;
I-13). `internal/http/middleware/browser`: `CORS` (first in `APIMiddleware`: `Vary: Origin`, the
exact allowed origin with credentials, preflights answered 204 before L-1) and `Guard` (after
`RateLimit`: on unsafe methods of a `gen.Operation.Browser` operation — not a service one, body
JSON or none — the refresh cookie without `Origin` or an `Origin` outside the clients' union is
`403 ORIGIN_NOT_ALLOWED`, a non-JSON body `422`); it keeps the cookie (`browser.RefreshCookie`) and
`browser.Origin` for handlers. The allowed origins are `clients[].origins`. A cookie request
answered `SESSION_INVALID` clears the cookie through `problem.WithSetCookie`. Tests:
`internal/app/refresh_*_pg_test.go` (`newRefreshEnv` over `newMFAEnv`, `backdate`),
`internal/app/successors_pg_test.go`, `internal/http/middleware/browser`, `cmd/auth1/refresh_test.go`
(`startRefreshServer`) and `cmd/auth1/successors_test.go`.

Client origins (TDD-04 §4.2): beyond `Guard`'s union, each browser use case that knows the client
checks the `Origin` against that client's own with `app.ClientOrigins.Check` (`ORIGIN_NOT_ALLOWED`
for an `Origin` present and not the client's; none passes, as a native call; a client with no
origins admits none). The handler passes `browser.Origin(ctx)` as the command's `Origin`;
`clientOrigins` in `cmd/auth1/refresh.go` fills `RegistrationOptions`, `SignInOptions` (enrolment
uses its sign-in's) and `RecoveryOptions.Origins`. The client comes from the body (`client_id`:
sign-in, registration start, resume request, reset request; checked right after the client is
known) or from the flow found by handle or link (registration verify, resend, link confirm and
complete, sign-in second step, enrolment start and confirm, reset start and complete; checked after
the unlocked find, before any transaction). Each refusal is audited like the step's other refusals
and writes nothing else. A resume code names no client: `VerifyResume` drops the candidates whose
flow's client refuses the `Origin` before any try, so the answer stays the same `CODE_INVALID`
(I-20), and `VerifyOTP` answers a foreign `Origin` that same way. Tests: `internal/app/registration_origin_test.go` (`testOrigins`, also in the pg
environments), `internal/app/origin_pg_test.go` (`tables` digests every table but the audit) and
`cmd/auth1/origin_test.go` (`regServer.postFrom`).

Introspection (TDD-04 §6, SDD D-12): `POST /v1/introspect` (form only; `tokens:introspect`) is
`app.Introspection` (`NewIntrospection` refuses a missing dependency or no `Clients`;
`newIntrospection` in `cmd/auth1/introspection.go`, mounted with `(*handlers.API).WithIntrospection`
with the `auth1_introspections_total{caller, active}` counter, which counts each 200 only). Steps
1–2 are `app.AccessTokens`, filled by `tokens.Validator.ValidateAccess` over `Validate` (one parser;
`tokenConfig(cfg)` is shared with client credentials): a refusal matches `app.ErrAccessTokenInvalid`,
an unusable key `app.ErrSigningKeyUnusable`, and a `kid` not found while `PublicKeys.Published`
says the set is not known yet `app.ErrPublishedKeysUnknown` (checked after `Key` found nothing, then
validated once more if the set became known meanwhile; `Validate` itself still calls it
`ErrUnknownKey`). Step 3 is `app.IntrospectionStore`, `postgres.Sessions.IntrospectSession` (also the
bearer middleware's read), decided by `app.TokenSession` (shared with the middleware): one
`SELECT` joining `sessions` and `accounts` on primary keys, outside any transaction, locking
nothing, `live` from `sessionLive` at the database's `now()`. A token of a client no longer
configured (read nothing), an unknown, revoked or expired session, one whose account or client is
not the token's, or an account that `account.Introspection` does not make active (pending, deleted)
is `Introspected{}` (`Active` nil), answered as exactly `{"active":false}`; otherwise
`Introspected{Active: &ActiveToken{…}}`, the token's own claims (`sub, aud, sid, client_id, roles,
status, amr, exp, iat, jti`; no `iss`) with the account's status **now** (T-8). Every 200 has
`Cache-Control: no-store`; a missing or empty `token` (the binder does not check `required`, and a
JSON body binds nothing) or a `token_type_hint` other than `access_token` is `422`; a store failure,
an unusable key or unknown keys is `503`, never inactive (a request whose context ended logs at
Debug, not Error). No audit row; an inactive answer logs a fixed `reason` at Debug with the caller
id only. The audience is not compared with the caller (T-24). `gen.Routes` refuses a query string
on a `gen.Operation.Form` operation (`introspectToken`, `issueServiceToken`) with `gen.ErrFormQuery`
(`422`), as the generated binder's `ParseForm` reads the query too. Tests:
`internal/app/introspection_test.go` (fake ports), `internal/adapters/postgres/sessions_introspect_test.go`,
`internal/app/tokens/access_test.go` (`syncingKeys`), `internal/http/handlers/introspection_test.go`
(`newIntrospectRig`) and `cmd/auth1/introspection_test.go` (`startIntrospectServer`: the
client-credentials server plus mesh callers `introGateway`, `introNotifier`; `forgeClaims` re-signs
with the example key).

Bearer requests (TDD-04 §1, §2): `internal/http/middleware/bearer` (`bearer.New`, refusing a
missing dependency; `newBearer` in `cmd/auth1/me.go`) is in `server.Options.APIMiddleware` after
`caller.Resolver` and before idempotency. It passes every operation that is not a bearer one
(`gen.Operation.IsBearer`). It takes exactly one `Bearer` value, validates it with
`tokens.Validator.Validate` only (every client's audience and the self audience, so a service
token is `TOKEN_INVALID`), then reads the session through introspection's `app.IntrospectionStore`
and decides it with `app.TokenSession`, as introspection does: a session unknown, revoked,
expired, or of another account or client, or an account that can hold no token (pending,
deleted), is `401 TOKEN_INVALID` with `WWW-Authenticate: Bearer error="invalid_token"` (`Bearer`
when none was sent); a validator or store fault is `503`. The principal is restricted when the
token is or the account is suspended or banned **now** (SDD §8.1), so a full token of an account
suspended since does not outlive the change. A restricted principal on an operation without
`x-auth1-restricted: true` (`gen.Operation.Restricted`; routegen refuses it on an operation without
`bearer`) is `403 ACCOUNT_RESTRICTED`, before any handler, so a new operation is restricted by
default (T-28). On an operation that also takes `refreshCookie` (sign-out), a request carrying the
cookie with no `Authorization`, or whose token is refused as invalid or for its session (an expired
token, say), passes without a principal, so the handler signs out by the cookie; the middleware
never clears the cookie (a `503` keeps it, to retry). Each refusal logs only the request id, route
pattern and decision. Handlers read `bearer.From(ctx)` (a `Principal`: account, session, client,
restricted) and copy it into an `app.CurrentSession`, never headers or the token; both print and log
redacted; without one they answer `TOKEN_INVALID`.
`app.Me` (`newMe`, `(*handlers.API).WithMe`) serves `getMe` (roles ∩ the client's
`allowed_roles`, `[]` unless active; identifiers masked by `identifier.Type.Mask`: `MaskEmail`,
`MaskPhone`; a type no longer configured shows `•••` and logs its type), `listMySessions` and
`updateMe` (under the account lock `fullAccess` re-checks the status, `TOKEN_INVALID` or
`ACCOUNT_RESTRICTED` for a status change that raced the middleware; `Accounts.SetProfile`,
`account.profile_updated` with the changed fields, audit `profile.update`, and the answer built in
the same transaction, so a committed change never answers an error; a change that changes nothing
rolls back). `app.MySessions` (`newMySessions`, `WithMySessions`) serves
`revokeMySession` (session lock only, `user_revoked`, audit `session.revoke`),
`signOutOtherSessions` (account lock, `fullAccess`, the caller's session live, `RevokeAllExcept`,
audit `session.revoke_others`) and `signOut` (the access token's session, else the cookie's found by
`FindToken`, so a just-rotated token still ends it; `signed_out`, audit `session.sign_out` with
`via`; to a request that carried the cookie the handler clears it on a 204 and on a final 4xx,
but not on a 429 or 503, where the session may still be live). Each checks the Origin against the
client's own and emits no event; a session revoked already answers as a success and writes
nothing. `app.RequestMeta` is the Origin and client IP: these operations declare no `User-Agent`,
so their audit rows have none. Tests: `internal/http/middleware/bearer` (`TestBearerRestricted`
sweeps every bearer operation), `internal/app/me_pg_test.go`, `me_update_pg_test.go`
(`newMeEnv`), `mysessions_pg_test.go` (`newMySessionsEnv`), `internal/http/handlers/me_test.go`
(`meRig` puts a principal in the context) and `cmd/auth1/me_test.go` (`signInServer.call`,
`nativeTokens`, `resign` / `resignWith` for a token with other claims).

Reauthentication, password and TOTP changes (TDD-03 §1.5, §5): `app.Reauthentication`
(`NewReauthentication`; `newReauthentication` in `cmd/auth1/credentials.go`, over
`newCredentialPorts`) is the one check of every sensitive operation, for WP-62 and WP-63 too; never
verify a password or a second factor for one by hand. An operation calls `Password(ctx,
ReauthRequest{Current, Proof, Meta, Action, Require, Shadow})` outside any transaction, does its
slow work (a hash, a secret), then `Do(ctx, passed, op)`, whose `op(ctx, in)` makes the writes under
the account lock; `Do` then writes the success audit, to whose `in.Details` (`bucket`,
`second_factor`) `op` may add; it opens no transaction of its own. Call both outside any
transaction. `op` returns `(answer, err)`:
either rolls everything back, so the code sent was not accepted and stays usable, and only `answer`
is audited, by `Do`, so a refusal from a port is returned as `answer`. `op` may lock flows and challenges: `Do` re-reads the caller's session without
a lock (G-5). `Password` checks the Origin, L-2 (and L-12 with a `second_factor`), the status
(`fullAccess`), the session, `Require(hasTOTP)` (for `MFA_STATE_INVALID`; an operation that
must check its state after reauthenticating leaves it nil and answers from `op`), L-11 for an
account with TOTP, the throttle's delay, then the password; `Do` repeats the status, session,
`Require` and L-11, refuses a `changed_at` that moved, runs `SecondFactor.Verify` and resets the
bucket. The bucket is the session's device (`IntrospectedSession.DeviceID`), else `untrusted`.
Every failed part, a missing factor included (it counts in `factor_failures`), is the same
`REAUTHENTICATION_REQUIRED`; the audit's `failed` says which (`password`, `second_factor`,
`second_factor_missing`, `password_changed`). `Shadow` is the slow work a success does next, run on
a failed one so that both take as long. `app.PasswordChange` (`(*handlers.API).WithPasswordChange`)
answers `PASSWORD_REJECTED` only from `op`, cancels the open `sign_in`,
`email_change` and `phone_change` flows (`cancelPasswordFlows`, `password_changed`: the old password
may have begun them; the password reset does the same), revokes every other session (`password_changed`), sends
`notice_password_changed` (`how: changed`) and emits `account.password_changed`
(`app.PasswordChanged`). `app.MyTOTP` (`WithMyTOTP`) has `StartReplacement` (a `totp_replacement`
flow with `pending_secret`, for `mfa.replacement_flow_ttl`), `ConfirmReplacement` (any live session
of the account with the handle; the code against the pending secret, `ReplaceTOTP` at its step, so a
step the old factor used is a wrong code; L-10, L-11; recovery codes kept) and
`RegenerateRecoveryCodes`; these three emit no event. `totpKit` (`internal/app/totpkit.go`) makes the
URI, label and recovery codes for these and for `Enrolment`; `refuse` audits a refusal for any use
case. A step for a bearer caller that finishes a flow starts its transaction with
`Reauthentication.lockCaller` (account lock, `fullAccess`, live session). `countWrongPassword`,
`SecondFactor.Fail` and `refuse` write on `outlive(ctx)`, so a disconnect after the verdict leaves
no guess uncounted, and a wrong password is counted before, not with, its audit. Tests: `internal/app/reauth_env_pg_test.go` (`newReauthEnv`, `browser`, `proof`,
`countingHasher`), `reauth_pg_test.go`, `passwordchange_pg_test.go`, `mytotp_pg_test.go`,
`internal/http/handlers/credentials_test.go` and `cmd/auth1/credentials_test.go` (T-32;
`signInServer.me`, `proofJSON`).

Account control (TDD-05 §6, SDD D-14): `app.AccountControl` (`NewAccountControl` refuses a missing
dependency; `newAccountControl` in `cmd/auth1/accountcontrol.go`, mounted with
`(*handlers.API).WithAccountControl(c, pw)`, nil: `501`) has `SetStatus`, `SetRoles` and
`RevokeSessions` (and `Close` and `ResetMFA`: Support operations, below), and is the pattern for the
other service writes. Each method calls
`serviceWrites.run(ctx, w, action, accountID, op, render)` (`internal/app/servicewrite.go`), which
refuses a write whose `Caller` is missing or not its key's, runs `op` through `Idempotency.Run`, so
the key is the first lock, and audits a refusal (`IDEMPOTENCY_KEY_REUSED` included) after the
transaction with its code only, on a context the caller's hang-up does not end (a replay would never
audit it); a replay, a failure (5xx) and a body refused before `Run` are not audited, and an entry
that cannot be written is logged. `op`, in order: `Accounts.GetForUpdate`; decide (a refusal is a
`*domain.Error` and moves no version); write; `Outbox.Event`, the operation's own event first;
`Notices.Send`; the success audit (`ServiceWrite.entry`); last, for an operation that answers with
it, `record`. `DirectoryStore.Records` gives an account locked in the transaction the version its
commit will set, so nothing may write an event after it, and it is read without values, so an answer
never has `identifiers`. `ServiceWrite` is the `app.ServiceCaller` and the `app.IdempotencyRequest`;
events carry `ServiceActor(w.Caller)`, and `Auth1-Actor` goes only there and into the audit's
`on_behalf`. Status rules are `account.Transition` alone (`deleted` is refused before it: closing
has its own operation); a no-op answers `200` with `changed: false` in the audit and no event of its
own, and still moves the version by the lock. Sessions are revoked by `revokeAll`, which emits
`account.sessions_revoked` only when there were any: with `revoke_sessions` (`status_change`, on a
no-op too), when a role is removed and `roles.revoke_sessions_on_removal` is on (`roles_removed`;
adding never does), or by `RevokeSessions` (`service_revoked`, with `notice_sessions_revoked`).
Roles on a `pending` or `deleted` account are `STATUS_TRANSITION_INVALID`; `granted_by` is
`service:<caller id>`. Handlers check only the body's shape before `Run` (`badField`; a missing
`roles` is never an empty set), build the `ServiceWrite` with `serviceWrite(ctx)`, render with
`idempotency.Render` / `RenderError(ctx, pw, err)` and return the operation's wrapped
`idempotency.Response`. Tests: `internal/app/accountcontrol*_pg_test.go` (`newControlEnv` over
`newRefreshEnv`, `write(key, same)`), `internal/app/servicewrite_test.go`,
`internal/http/handlers/accountcontrol_test.go` (`controlRig`) and
`cmd/auth1/accountcontrol_test.go` (`TestAccountControlAPI`: T-13, and T-25 for the statuses `PUT` accepts, on one server; closing is
T-27, below; `controlServer.write`).

Email and phone changes (TDD-02 §7, SDD D-11): `app.IdentifierChange` (`NewIdentifierChange` refuses
a missing dependency; `newIdentifierChange` in `cmd/auth1/identifierchange.go`, mounted with
`(*handlers.API).WithIdentifierChange`, nil: `501`) has `StartEmail`, `StartPhone`, `VerifyPhone`,
`ResendPhone` and `ConfirmEmailLink`. Both starts go through `Reauthentication`; what they check
before the password (`newValue`: Origin, the policy, L-8 once per message) must not tell whether it
was right, so `available` (`IDENTIFIER_TAKEN`; the account's own value is `VALIDATION_FAILED` on
`new_email` / `new_phone`) runs only in `op`. A session of a client without a `link_base_url` cannot
start an email change (`422`). `finish` is the one way to apply a change, for support's changes too: under the
account and flow locks it calls `apply` and completes the flow. `apply` takes the event's actor, asks
nothing about who confirmed, retires the old identifier and adds the new one under a savepoint,
cancels the account's open `sign_in` flows (`identifier_changed`: one may have passed a code sent to
the old address), emits `account.identifier_changed` (`app.IdentifierChanged`, ids only; `previous_identifier_id`
absent when one was added) and sends `notice_identifier_changed`: an email change's to the old
address, already retired (`Notice.To`), a phone change's to the account's email, or the old phone in
a deployment with no email type (a change by support tells every address: Support operations,
below). `IDENTIFIER_TAKEN` rolls back the savepoint alone, and the caller
commits: the proof is used, the flow is cancelled `identifier_taken`, the old identifier stays.
Email: `POST /v1/verification-links/confirm` stays `Registration.ConfirmLink`, which counts L-12,
finds the link, checks the Origin and hands an `email_change` flow to
`RegistrationDeps.EmailChange` (`EmailChangeConfirmer`; tests that confirm none pass
`noEmailChange{}`). `EmailChangeState.Met()` says whether every address that must confirm has. A link
has no session, so only an `active` account's applies, and under `required` the address asked must
still be the account's; otherwise `CHALLENGE_CLOSED`, nothing written. The flow lives
`links.verification_ttl`, its handle is given to nobody. Phone: the flow lives
`flows.phone_change_ttl`; verify and resend take any live full session of the flow's account (another
account's flow is `CHALLENGE_CLOSED` and counts nothing) through `Reauthentication.lockCaller`. An
OTP whose wrong tries count in L-11 is tried with `tryOTP` in the transaction, which commits a wrong
try, then `SecondFactor.wrongOTP` after it (`internal/app/otptry.go`, shared with the reset's
step-up; the sign-in code uses `tryOTP` alone). `Challenges.OpenEmailChangeOld` / `OpenEmailChangeNew` / `OpenPhoneChange` open the
challenges and `SendAll` sends to several addresses all or none, taking the address locks by type,
then value (two crossed changes must not deadlock). `cancelPasswordFlows` is what a password change
or reset cancels: open `sign_in`, `email_change` and `phone_change` flows. Tests:
`internal/app/identifierchange_env_pg_test.go` (`newIdentifierEnv` over `newReauthEnv`, `withNotify`,
`withTypes`, `secret`, `link`, `applied`, `changedNotices`, `leaksNothing`), `emailchange_*_pg_test.go`,
`phonechange_pg_test.go`, `internal/http/handlers/identifierchange_test.go` and
`cmd/auth1/identifierchange_test.go` (T-6; start an email change on `web`: `native` has no links).

Self-service MFA (TDD-03 §4.2, §5.4, SDD I-16): `app.MyTOTP` also has `Enable`, `ConfirmEnable` and
`Remove` (`POST` and `DELETE /v1/me/totp`, `POST /v1/me/totp/confirm`). `Enable` refuses a confirmed
factor (`MFA_STATE_INVALID`) before the password is verified, else stores the secret with
`Accounts.StartTOTP`, the same unconfirmed row a forced enrolment uses, so the later start wins.
There is no flow: `ConfirmEnable` takes any live session of the account, `CHALLENGE_CLOSED` when no
secret was started or it is older than `mfa.replacement_flow_ttl` (`TOTPFactor.Age`, by the
database's clock), and a wrong code counts in `factor_failures` alone, without `attempts_left`.
`totpKit.confirm` is the one confirmation of a new factor (step, recovery codes, notice,
`account.mfa_enrolled` with its `via`), for `Enrolment` too. Enabling revokes no session and leaves
every `amr` as it was. `Remove` answers success and writes nothing, not even an audit, when TOTP is
off, before the password or by the time of the lock (but a removal from another session revoked this
one: `TOKEN_INVALID`); an unconfirmed secret is off and stays. Otherwise, with `eraseMFA`, it erases
the factor and every recovery code and cancels the open `sign_in` and `totp_replacement` flows
(`mfa_removed`), then revokes the other sessions (`mfa_removed`), sends `notice_mfa_changed`
(`change: removed`) and emits `account.mfa_removed` (`app.MFARemoved`), never
`account.sessions_revoked`. `eraseMFA` runs before a session is locked (G-5). Tests: `internal/app/mytotp_enable_pg_test.go`,
`mytotp_remove_pg_test.go` and `TestT37SelfServiceMFA` in `cmd/auth1/credentials_test.go`.

Invitations and bootstrap (TDD-02 §8, §8.1, SDD D-11): `app.Invitations` (`NewInvitations`;
`newInvitations` in `cmd/auth1/invitations.go`, mounted with `(*handlers.API).WithInvitations(i, pw)`)
is built over the `*Registration` an accepted invitation continues as, whose ports, policy and
`Challenges` it uses, plus `Challenges` of its own with `LinkTTL` = `links.invitation_ttl` (the
flow's lifetime too). `Create` goes through `serviceWrites.run`; `create` is the same operation for a
service and for bootstrap (`inviter`: actor and `granted_by` `<kind>:<id>`). It stores a `pending`
account with an unverified email, its roles and **no password** (`account.NewAccount.Password` nil),
opens the flow and sends the link (`OpenInvitation`, `Messages.InvitationLink`, the only builder of
the `display_name` reference). At least one role must be in the client's `allowed_roles`. It emits
no event. A send refused by L-7 or L-9 is a 429 that rolls everything back and leaves the key free,
since nothing can send an unaccepted invitation again. `Accept` takes the link's token, or the
`FlowID` and `Handle` a resume gave; the policy and the hash come before its transaction (G-4), and
every refusal rolls back, so the link stays usable. It verifies the email unless a resume has, sets
the password, replaces the handle and opens registration's verification for each other type; the
flow's expiry does not move. Until then `unaccepted(f)` makes `findFlow` (verify, resend, complete)
and verification links answer `CHALLENGE_CLOSED`: never decide from `PendingTypes`, which a resume
can empty while the account has no password. `Registration.Complete` serves both kinds: an
invitation keeps its invited roles with their grants, and its `account.registered` has `client_id`
`invitation`, a client id `config.Validate` refuses. `app.Bootstrap` is the job `bootstrap` (lock 6,
`Every: 0`), built only when `loadBootstrap` (for `config check` and `serve`) finds an address in
`bootstrap.emails_file`; it then needs a client with a `link_base_url` that allows every bootstrap
role. An account past `pending` with a bootstrap role ends it; otherwise it judges each email alone
(`BootstrapStore.Invited`, which is
`ErrInvitationExpired` until flow expiry has released an expired one, so the run is retried), under the key `bootstrap:<bidx>` of the caller `system`; a refused send, a
failure or a key still held with no open invitation (`ErrInvitationKeyHeld`) fails the run, so the
scheduler retries it with a growing wait, and logs name an email by its line in the file alone.
`challengeRules(cfg, linkTTL)` in `cmd/auth1` builds every flow's rules. Tests:
`internal/app/invitations_*_pg_test.go` (`newInviteEnv`), `bootstrap_pg_test.go` (`newBootEnv`) and
`cmd/auth1/invitations_test.go` (T-21, `inviteServer`, `TestBootstrapThroughServe`).

Retention (TDD-01 §5, TDD-08 §7): three jobs over `postgres.Retention`, wired in
`cmd/auth1/jobs.go`: `app.Purge` (`purge`, lock 3, hourly), `app.DetailClearing`
(`audit-detail-clearing`, lock 4, hourly) and `app.AuditPartitions` (`audit-partitions`, lock 5,
hourly, since a missed or failed run waits a whole interval: this month and the next 2). Each purge
and clearing method takes one batch, `(ctx, olderThan, limit)`, by
the database's `now()`, `FOR UPDATE SKIP LOCKED`; `runRetention` repeats it, a transaction each,
until a batch is short, logs `kind` and `count`, logs a failed kind at once (`retention kind failed`:
the scheduler drops the error of a cancelled run), and lets the other kinds run when one fails. The
rules for a new statement: `= ANY(ARRAY(SELECT … LIMIT ? FOR UPDATE SKIP LOCKED))` (a join to a CTE
scans the table), an index on the cut-off column, parents locked before children are deleted
(G-5), and an entry in `retentionStatements` (`TestRetentionPlans`). A new table that references
`accounts`, `flows`, `challenges` or `sessions` must be deleted in `retention.go` (`accountTables`,
`deleteFlows`, `deleteAccounts`, and for a child of `challenges` or `sessions` also the
`deleteDueWith` statements, which take one child table and which no test checks for a new one), or
the purge fails on its foreign key; `TestPurgeExpiredAccounts`
finds the tables from the catalogue and fails until `fill` has a row in it. Only an account deleted while `pending` is ever deleted:
`pendingMark` finds it by a `registration` or `invitation` flow whose `cancelled_at` equals the
account's `status_changed_at`, so whatever closes a pending account must cancel its flow and call
`Accounts.ApplyStatus` in one transaction, or its rows stay for ever; the flow purge leaves such a
flow alone. A closed challenge is purged only once its flow has closed, since a resend and a reset
read it. The purge takes account locks without `GetForUpdate`, so it moves no version, and
writes no event or audit row. `config.Validate` refuses a retention shorter than what reads the rows
(`internal/config/retention.go`; `revoked_sessions` has no minimum); a new reader of old rows adds its minimum there. Unpublished
outbox rows are never purged, and audit rows never deleted: `auth1_app` may update only their `ip`
and `user_agent` (I-11). Tests: `internal/adapters/postgres/retention_*_test.go` (`retentionDB`),
`internal/app/purge_pg_test.go` (overlapping leaders, purges beside requests) and
`cmd/auth1/retention_test.go`.

Support operations (TDD-05 §6, TDD-03 §6, TDD-02 §7.2, SDD D-11, D-14): all three go through
`serviceWrites.run`. `AccountControl.Close` (`DELETE /v1/accounts/{accountId}`) decides by
`account.Transition`; `Accounts.ApplyStatus` erases the credentials and retires the identifiers but
ignores `Effects.CancelFlows` and `Effects.RevokeSessions`, so `Close` itself cancels the open flows of
every `flow.Kinds()` (`account_closed`; a new kind is covered by being listed there), then revokes the
sessions (`account_deleted`). It emits `account.deleted` alone, for a `pending` account too; an account
already closed is `204`, audited `changed: false`. Personal data stays until `auth1 accounts erase`; the
rows of an account closed while `pending` go with the purge (Retention, above; `TestPurgeClosedAccounts`).
`AccountControl.ResetMFA` uses `eraseMFA` (`mfa_reset`) whatever it finds, so an unconfirmed secret and
a waiting enrolment or replacement end too; only a confirmed factor makes it revoke every session, send
`notice_mfa_changed` (`change: reset`) and emit `account.mfa_reset`, else it is `204` with
`changed: false`. `pending` and `deleted` are `STATUS_TRANSITION_INVALID`. Neither emits
`account.sessions_revoked`. `app.SupportChange` (`NewSupportChange` over the built `IdentifierChange`;
`newSupportChange` in `cmd/auth1/identifierchange.go`, mounted with
`(*handlers.API).WithSupportChange(s, pw)`, nil: `501`) opens the same `email_change` flow with
`openEmailChange` and `confirm_old: support`; `identifier_changes.confirm_old_email` cannot be set to
it. Email only, an `active` account only, and a required `client_id` with a `link_base_url`. Nobody
receives the flow's handle, a send refused by L-7 or L-9 is a 429 that rolls everything back and
leaves the key free, and no per-IP limit applies. The flow keeps the service and its `Auth1-Actor` in
`EmailChangeState.StartedBy` (set exactly with `support`), and `ConfirmEmailLink` passes it to `finish`
as the event's actor; the confirmation's audit keeps the account as actor. `apply` with a service actor
tells every address the account had, by `Notices.SendEach`, as the start does: each verified identifier
once, by its own channel, the phone by SMS even when the deployment has an email type. So a
deployment with phones needs the `sms.txt` of those two notices. `newIdempotency` in `cmd/auth1` builds
the runs of every service write. Tests: `internal/app/accountclose_pg_test.go`, `mfareset_pg_test.go`
(`newResetEnv`; `inTurn` runs two transactions in a set order), `supportchange_pg_test.go`
(`newSupportEnv`) and `cmd/auth1/supportoperations_test.go` (T-27, T-33; `controlServer.write` with an
empty operation closes the account).

Operator commands (TDD-08 §1, TDD-01 §3, §5.1, TDD-04 §2, §5.3): `internal/ops` over the ports in
`internal/app/operator.go`, whose stores are `internal/adapters/postgres/operator_*.go`; a new command is
wrapped in `operatorCmd` (`cmd/auth1/operator.go`: `--config`, `--actor`, and a `check` that runs before
the configuration is read, where `--confirm` is judged) and audited through `ops.run`: `succeeded` in the
change's transaction, `finished` for work done outside one, `failed` after it, both on a context that
outlives an interruption, with a fixed text from `reason`, never the error's. `UnitOfWork.Do` matches
`app.ErrCommitUnknown` when a COMMIT was sent and not answered (`outcome unknown`). `Keys.ForceActivate` only moves `first_published_at` back, for a key `active`
or `next` in the file. `Sessions.RevokeAll` takes the sessions live at its start, 100 accounts a
transaction, each with its event and audit row, and waits `SettleWait` for transactions begun before it
(`ErrOpenTransaction`); `lockAccounts` locks accounts for a store without opening
their names. `Fields.Reencrypt` reads without a lock, seals outside any transaction and replaces a value
only if it is still the one read (`FOR NO KEY UPDATE SKIP LOCKED`), so it moves no version; it repeats
until a pass finds nothing and is `ErrStillSealing` when that never comes. It takes the new key's id (`--key`)
and refuses a keyring with another active (`ErrKeyNotActive`). Its pages must come from the primary key
(`TestReencryptPlans`). **A new encrypted column goes in
`sealedColumns`, a new blind index in `OperatorIndexes.Rebuild`** (`TestEveryEncryptedColumnCovered`,
`TestEveryBlindIndexCovered`), and a new place for personal data in `OperatorAccounts.Erase`.
`Indexes.Rebuild` is one transaction, refused while another connection of the service's role exists.
`Accounts.Erase` takes `deleted` accounts only and keeps a registration or invitation flow, which the purge
finds the account by. Tests: `internal/ops/*_test.go` (`newOpsEnv`, real repositories; `withKeys` is a
replica under other keys; `newRebuild` closes the service's pool) and `cmd/auth1/operator_test.go`.

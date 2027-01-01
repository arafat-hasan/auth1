# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project status: 1.0

auth1 1.0 is built and its release is prepared (#59). **The design documents are the source of truth for new
work.** Nothing runs in production yet. From `v1.0.0` on, a schema change is expand and contract, and no
breaking change of a contract is allowed within `/v1` or a `dataversion`. `CHANGELOG.md` says what a version means.
The prototype from before 1.0 is in git history only.

| Document | Role |
|---|---|
| `docs/design.md` | SDD: needs, decisions D-1…D-19, state models, invariants I-1…I-21, threat model, acceptance tests T-1…T-38 |
| `docs/tdd/TDD-01` … `TDD-08` | TDDs: how each area is built (schema, flows, MFA, tokens, service access, events, abuse, operations) |
| `api/openapi.yaml`, `api/asyncapi.yaml` | Contracts. Wire shapes are final here |
| GitHub issues: roadmap #69 → milestone issues #60–#68 → work packages `WP-NN` (label `work-package`) | The implementation plan. Read a work package with `gh issue view <n>`; its step plan goes in the issue under `## Steps` when work starts. Branch `wp-NN-<slug>`, one PR per work package with `Closes #<n>`. See `docs/plan/README.md` |

Rules for design and implementation work:
- When a TDD needs to change a decision, change the SDD first. When a contract and a TDD disagree on a wire shape, the contract wins and the TDD is corrected.
- Keep the code product-agnostic: no product names in code, default config or migrations (D-1).
- Key choices:
  - UUIDv7 ids;
  - Argon2id with a pepper;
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
make load                  # the load test at the targets of SDD §5; LOAD_ARGS='-runs 3 -lose 1'. Ask before running it: it takes the machine
make load-hash             # the time of one Argon2id hash under a pod's limits; make load-smoke: the scripts alone, a minute
make lint                  # go vet + golangci-lint v2 (.golangci.yml)
make vuln                  # govulncheck ./..., also run every day (TDD-08 §10.1)
make generate              # go generate ./...: internal/http/gen from api/openapi.yaml (CI fails if stale)
make spec-lint             # vacuum (api/vacuum.yaml) on openapi.yaml, AsyncAPI CLI on asyncapi.yaml
make spec-diff             # fails on a breaking change of api/ since the newest vX.Y.Z tag, and on one that keeps info.version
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
make check-release         # what release.yml does with the image, without publishing it; a few minutes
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

## Rules that apply everywhere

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

- **Transactions:** a change and its outbox rows commit together (I-7). Never hash a password or call the network
  inside a transaction (G-4).
- **Lock order** (G-5, TDD-01 §4.2): account, then flow, then challenges; a session last, and no account lock
  after it. The SMS budget is the last lock of all. A wrong order is `postgres.ErrLockOrder`.
- **Never logged**, nor in an error, event, audit detail or metric label: secrets, tokens, client IPs and
  identifier values (G-6). Audit rows keep the IP and user agent in their own columns.
- **Errors:** a domain failure is a `*domain.Error` with a `domain.Code`; only `internal/http/problem` maps a
  code to its status.
- **Origins:** a browser use case that knows the client checks the `Origin` with `app.ClientOrigins.Check`.
- **Never edit** `*_gen.go` (run `make generate`) or an applied migration (add a new one).
- **Tests come first**, and every invariant I-n has a test that fails without its enforcement (G-7).

## When you add something

The rule file named has the details.

| New | Also needs | Rule file |
|---|---|---|
| Table | Grants, an index for each foreign key, deletion in `retention.go`, its row in `docs/security/inventories.md` | `postgres`, `jobs-and-retention`, `security-verification` |
| Encrypted column or blind index | `sealedColumns` or `OperatorIndexes.Rebuild`, and its row in `inventories.md` | `operator-commands`, `security-verification` |
| Place for personal data | `OperatorAccounts.Erase` | `operator-commands` |
| API operation | The contract first, `make generate`, an example in `test/zap/seed.go` | `http`, `security-verification` |
| Configuration key | Its default and its line in `config.example.yaml`; for a secret file, its Secret and mount in both pods and its row in `inventories.md` | `configuration`, `deployment`, `security-verification` |
| Metric, label value or alert | The catalogue in TDD-08 §5.2, `startCounters`; for an alert, its runbook and tests | `metrics` |
| Job | A lock id never used before, and its name in both job alerts | `jobs-and-retention`, `metrics` |
| Rate limit | `cmd/auth1/limits_test.go` | `abuse-protection` |
| Anything that whoever deploys or calls auth1 notices | Its line in `CHANGELOG.md`, under the next version | `deployment` |
| Top-level directory the binary needs | `Dockerfile` and `.dockerignore` | `deployment` |
| Acceptance case or threat in the SDD | Its `TestT<n>…` in `test/e2e`, or its row in `docs/security` | `end-to-end`, `security-verification` |

## Rules by area

`.claude/rules/<name>.md` loads by itself when a file it covers is opened. Read it yourself when planning work on
an area before opening its files.

| Area | Rule files |
|---|---|
| HTTP and callers | `http`, `bearer-requests`, `refresh-and-origins`, `service-callers` |
| Storage and crypto | `postgres`, `flows`, `crypto-and-keys`, `tokens-and-sessions` |
| Accounts and sign-in | `identifiers-and-password-policy`, `registration`, `completion-and-enrolment`, `invitations`, `sign-in`, `mfa`, `recovery`, `account-changes` |
| Service APIs | `directory`, `service-writes` |
| Messages and events | `delivery`, `outbox-relay` |
| Operations | `abuse-protection`, `jobs-and-retention`, `metrics`, `operator-commands`, `configuration`, `deployment`, `runbooks` |
| Verification | `end-to-end`, `load-tests`, `security-verification` |

**Notes about one area go in its rule file, never here.** This file stays under 200 lines. Write what the code and
the TDD do not show: traps, orders, and what else must change. A new rule file needs `paths` in its frontmatter,
or it loads in every session, and its name in the table above.

`TestClaude…` in `test/guard` checks this file, the rules, the skills and the hooks. The hooks of
`.claude/settings.json` format Go files, and refuse an edit of generated code or of a migration on `master`; do not
get round one with a shell command. Skills: `/work-package <n>` (only the user starts it), `add-migration`, `add-job`.

---
paths:
  - "internal/adapters/postgres/**"
  - "internal/testing/pgtest/**"
  - "migrations/**"
  - "deploy/postgres/**"
  - "internal/app/{uow,aftercommit,outbox}*.go"
  - "internal/app/{accounts,audit}.go"
  - "internal/testing/dockertest/**"
  - "cmd/auth1/migrate*.go"
---

# PostgreSQL and migrations

## PostgreSQL (TDD-01 §4, §6)

- `postgres.Open` builds the bun pool on pgx from `database.dsn_file` (read at start-up, never logged;
  outside `development` it refuses a DSN that does not verify the server's certificate).
- It is a `pgxpool` under `database/sql`, so its settings are the pgxpool's (not `SetMaxOpenConns`), and
  every wait for a connection, in a transaction or not, ends after `database.acquire_timeout` with
  `UNAVAILABLE`, `Retry-After: 1` (R-5); code that answers a store failure with an error of its own gives it
  a `RetryAfter` too; `postgres.OpenProbe` builds the one-connection pool that the `/readyz` check pings.
- `internal/app.UnitOfWork` is the transaction port; `postgres.UnitOfWork` runs one `READ COMMITTED`
  transaction, a nested `Do` joins it, and an acquire timeout or a connection lost before `COMMIT` is sent
  is `UNAVAILABLE`.
- A use case that changes an account locks it with `Accounts.GetForUpdate`; `Do` then sets its version,
  before `COMMIT`, past the events `postgres.Outbox` wrote about it (by one when none; TDD-06 §2), so
  nothing bumps the version by hand.
- `Outbox.Event` needs that lock and `Outbox.Delivery` a transaction (I-7); both `pg_notify('auth1_outbox',
  destination)`.
- `postgres.Audit` joins the transaction, or writes alone outside one.
- Repositories take their executor from `postgres.Conn(ctx, db)`: the open transaction, else the pool. bun
  uses `?` placeholders.
- Migrations are plain SQL in `migrations/` (embedded as `migrations.FS`), run by
  `internal/adapters/postgres/migrate` under an advisory lock; never edit an applied one.
- Roles (TDD-01 §4.1): a DBA runs `deploy/postgres/roles.sql` once per database to create `auth1_migrator`
  (runs the migrations, owns `public` and every object) and `auth1_app` (the service: `USAGE` only, plus the
  per-table grants in the migrations); `000001` fails, naming the role, without them.
- Every new table needs its explicit grants (`TestAppGrants`) and an index for each foreign key
  (`TestForeignKeysIndexed`).
- Audit partitions come from `auth_audit_create_partitions(months)`, a `SECURITY DEFINER` function that
  `auth1_app` may call.
- `internal/testing/pgtest` (test files only, enforced by `TestLayering`) gives each test a database, with
  the roles bootstrapped and the migrations run as `auth1_migrator`: `pgtest.DSN(t)` migrated from a
  per-package template, `pgtest.Empty(t)` empty, both as superuser, and `pgtest.As(t, dsn, pgtest.App)` the
  same database as another role; `pgtest.NewServer(t)` is a container of its own, without the roles, that
  the test can stop and start.
- A package using `DSN` or `Empty` needs `func TestMain(m *testing.M) { pgtest.Main(m) }`: `Main` removes
  the shared container when the tests end, because the testcontainers reaper (Ryuk) cannot be relied on: on
  a host whose `docker-proxy` does not pass on the client's disconnect, Ryuk never reaps.

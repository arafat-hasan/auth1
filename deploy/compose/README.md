# Local stack

auth1 in `development` with PostgreSQL 18, Redis, RabbitMQ and a fake notification service. It is for
development and tests only: its keys and passwords are public, and anyone who can reach it can act as
a service. Every port is published on the loopback address only.

From the repository root, start it and wait until auth1 is ready:

```bash
docker compose -f deploy/compose/compose.yaml up --build --detach --wait
```

`make compose-up` does the same and stamps the version. Stop it and delete its data with:

```bash
make compose-down
```

| Address | What |
|---|---|
| `http://localhost:8080` | The API, `/livez` and `/readyz` |
| `http://localhost:9090/metrics` | Metrics |
| `http://localhost:8025/messages?to=<address>` | The messages sent to an address, resolved, newest first |
| `http://localhost:8025/requests` | The delivery requests as they arrived, with references only, oldest first |

## Read a registration code

```bash
curl -s http://localhost:8080/v1/registrations -H 'Content-Type: application/json' -d '{"client_id":"native","display_name":"Ada","identifiers":{"email":"ada@example.org"},"password":"correct-horse-battery-staple","locale":"en"}'
```

```bash
curl -s 'http://localhost:8025/messages?to=ada@example.org'
```

`auth1` hands the fake service references only; the service resolves them through
`POST /v1/hooks/delivery/resolve` as `spiffe://cluster.local/ns/example/sa/notification`.

## How it starts

`postgres` healthy → `roles` (runs `../postgres/roles.sql` and sets the passwords) → `migrate` (as
`auth1_migrator`) → `auth1` (as `auth1_app`) → `ready`, whose health check is auth1's `/readyz`. The
order is held by health checks, so a script needs only `--wait`.

## Variables

| Variable | Default | |
|---|---|---|
| `AUTH1_HTTP_PORT`, `AUTH1_METRICS_PORT`, `NOTIFICATION_PORT` | 8080, 9090, 8025 | Published ports; 0 picks a free one, which `docker compose port` prints |
| `AUTH1_SECRETS_DIR` | `testdata/example/secrets` | Mounted as `/secrets` |
| `AUTH1_KEYS_MIN_PUBLISH_BEFORE_USE` | `0s` | How long a new signing key waits; 15 minutes by default elsewhere |
| `AUTH1_IMAGE`, `NOTIFICATION_IMAGE` | `auth1:dev`, `auth1-fake-notification:dev` | Images to build or, without `--build`, to use |

A second stack beside this one needs its own project name (`-p`) and ports.

## Replace keys while it runs

Copy `testdata/example/secrets`, start the stack with `AUTH1_SECRETS_DIR` set to the copy's absolute
path, and edit the copy. Write a new file and rename it over the old one, so that auth1 never reads
half a file. It reads its keyrings again every 30 seconds.

`make check-compose` tests all of this on a stack of its own, and removes it.

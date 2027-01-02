# TDD-08 — Operations, configuration and quality

| Field | Contents |
|---|---|
| Status | Final |
| Version | 1.0 |
| Date | 2027-01-01 |
| SDD | [design.md](../design.md) 1.0: D-1, D-18, D-19, §6, §13, §14, §15 |
| Owner | Arafat Hasan |

The binary and its commands, code layout, configuration, secrets, jobs, observability, runbooks,
testing and CI.

## 1. The binary

| Command | Purpose |
|---|---|
| `auth1 serve` | HTTP API, outbox relay, jobs |
| `auth1 migrate up \| down \| status \| create <name>` | Schema migrations (advisory-locked) |
| `auth1 config check` | Load and validate a configuration and its secrets, then exit. Used in CI and before deploys |
| `auth1 keys list \| force-activate <kid>` | Keyring state; skip the publication wait (audited) |
| `auth1 sessions revoke-all --account <id> \| --confirm all-accounts` | Revoke one account's sessions, or everybody's in batches (audited; TDD-04 §2) |
| `auth1 outbox list --parked \| retry <id> \| skip <id>` | Parked rows (audited) |
| `auth1 crypto reencrypt --key <id> \| rebuild-bidx` | Field-key rotation, beside live traffic; blind-index key rotation, with every replica stopped (audited; TDD-01 §3) |
| `auth1 accounts erase <id> --confirm <id>` | Erase a deleted account's personal data (audited; TDD-01 §5.1) |

Operator commands run as a Kubernetes job or `kubectl exec`, with the same configuration
(`rebuild-bidx` as a job: it needs every replica stopped). They
write `auth_audit` rows with `actor_kind = 'operator'` and the operator name from `--actor`
(required). Each run that reaches the database writes one, with counts and ids only, and
`sessions revoke-all --confirm all-accounts` also one for each account. A run refused, failed or
interrupted writes it as a `failure` with the reason; `outcome unknown` means that the database did
not confirm the commit, so the change may have been made. They connect as the service's role.
What `--confirm` asks for is checked before anything is read: a flag, not a prompt, so that it works
without a terminal.

## 2. Code layout *(guideline)*

```
cmd/auth1/                 main: subcommands, wiring
api/                       openapi.yaml, asyncapi.yaml
migrations/                000001_init.up.sql, …
internal/
  config/                  load, validate, floors
  domain/                  account, identifier, flow, challenge, session, policy (pure)
  app/                     use cases, one package per area; ports.go per package
  adapters/
    postgres/              repositories, unit of work
    redis/                 sliding-window limiter
    amqp/                  publisher with confirms
    delivery/              notification, direct, capture
    crypto/                field crypto, blind index, MACs, Argon2id hasher
    keyring/               signing keyring, JWKS
    metrics/               the outcome counters of §5.2
    botdefence/            bot defence: allows everything
    system/                clock (UTC), UUIDv7 ids
  http/
    gen/                   generated server and types
    handlers/              thin: decode → use case → encode
    middleware/            trace, access log, recover, body limit, client IP, origin, CORS, auth, scope, rate limit
    requestid/             request id: generated, returned in X-Request-Id, kept in the context
    problem/               domain.Error → problem details; the code → status table
    health/                /livez, /readyz and their checks
    server/                router, server timeouts, graceful shutdown
  worker/                  relay, jobs, leader election, gauges read from the database
  ops/                     operator commands
test/e2e/                  the acceptance cases of SDD §15, against the built image and the local stack
test/deploy/               what deploy/k8s must agree on with the configuration, and docs/runbooks with the code
test/security/             the form of docs/security: the ASVS checklist and the threat review
test/specdiff/             the event contract and both versions against a release (§10)
test/zap/                  the ZAP scan of the running stack: what it is given, and what passes
deploy/                    roles.sql, the local stack (compose), example Kubernetes manifests (k8s),
                           recording and alert rules (prometheus)
```

Dependency rule: `domain` imports nothing internal; `app` imports `domain` and its own ports;
`adapters` and `http` import `app`. A CI check (`go-arch-lint` or a small `go list` test) enforces
it.

## 3. Configuration

YAML file (`--config`), with environment overrides `AUTH1_<SECTION>_<KEY>` for scalar values. Secrets
are **files** named in the configuration, never values.

The file is read over the defaults below:
- A key with no value, such as a section whose keys are all commented out, keeps its default.
- A list in the file replaces the default list.
- A map of sections (`identifiers`) in the file decides which entries exist: a default entry the
  file does not name is dropped. An entry the file names keeps that entry's defaults under the
  values it sets, so `identifiers: { email: { verify: email_code } }` keeps email's `required` and
  `sign_in`, and drops `phone`.

```yaml
app:
  environment: production              # development | test | staging | production
http:
  listen: ":8080"
  base_path: ""
  issuer: https://id.example.com        # required
  trusted_proxies: [10.0.0.0/8, 127.0.0.1/32, "::1/128"]   # the ingress and the mesh's sidecar (TDD-07 §1)
keys:
  keyring_file: /secrets/signing/keyring.yaml
  min_publish_before_use: 15m
encryption:
  keyring_file: /secrets/fields/keyring.yaml
  blind_index_key_file: /secrets/fields/bidx.key
  mac_key_file: /secrets/mac/mac.key
  device_cookie_key_file: /secrets/mac/device.key
tokens:
  access_ttl: 15m                      # floor: at most 15m
  self_audience: ""                    # default: the issuer
  refresh_idle_ttl: 168h
  refresh_absolute_ttl: 720h
  refresh_reuse_grace: 10s             # at most 60s
clients:
  - id: web
    audience: example-web
    allowed_roles: [user]
    default_roles: [user]
    first_factors: [password]          # [password] | [password, otp]
    mfa: optional                      # optional | required (SDD D-8)
    otp_channel: sms                   # when otp is allowed: sms | email
    self_registration: true
    refresh_transport: cookie          # cookie | body
    origins: [https://www.example.com]
    link_base_url: https://www.example.com/account
identifiers:
  email: { required: true, verify: email_link, sign_in: true }
  phone: { required: false, verify: sms_otp, sign_in: false, calling_codes: [] }
passwords:
  min_length: 12                       # floor 8; 15 for strict NIST SP 800-63B-4 conformance (SDD D-7)
  max_length: 128                      # at least 64
  deny_list_file: /config/common-passwords.txt
  pepper_keyring_file: /secrets/pepper/keyring.yaml
  argon2:
    memory: 64MiB                      # floor 19MiB
    iterations: 2                      # floor 2
    parallelism: 1
    max_concurrent: 4
    queue_timeout: 2s
mfa:
  totp:
    issuer: Example                    # shown in authenticator apps
    label: email                       # email | display_name | none
    skew_steps: 1                      # at most 2
  recovery_codes: 10
  attempts_per_flow: 5
  sign_in_flow_ttl: 10m
  replacement_flow_ttl: 10m
otp:
  length: 6                            # floor 6
  ttl: 5m                              # at most 10m
  max_attempts: 3                      # at most 5
  cooldown: 15m
  resend_after: 60s
  max_sends_per_hour: 5
links:
  verification_ttl: 24h
  reset_ttl: 30m                       # at most 2h
  invitation_ttl: 72h
flows:
  pending_registration_ttl: 24h
  phone_change_ttl: 15m
recovery:
  via: email
  sms_step_up: false                   # SMS code for accounts without TOTP that have a verified phone (SDD D-10)
identifier_changes:
  confirm_old_email: required          # required | notify
roles:
  catalog: [user, admin]
  revoke_sessions_on_removal: true
bootstrap:
  roles: [admin]
  emails_file: /secrets/bootstrap/emails.txt
statuses:
  reason_codes: [policy_violation, admin_action]
  restricted_sign_in: true
locales:
  allowed: [en]
  default: en
delivery:
  adapter: notification                # notification | direct | capture (development only)
  notification:
    request_url: http://notification/v1/requests
  direct:
    smtp: { host: "", port: 587, from: "", username: "", password_file: "" }
    sms: { url: "", sender: "", token_file: "" }
    templates_dir: /config/templates
  retired_address_window: 168h
  notices:
    new_sign_in: false
  types: {}                            # purpose -> message type; defaults in TDD-06 §7
service_auth:
  mode: mesh                           # mesh | client_credentials | both; required outside development
  mesh:
    source: header                     # header | peer_cert
    header: x-forwarded-client-cert
    format: xfcc                       # xfcc | plain
    trusted_sidecar_cidrs: [127.0.0.1/32, "::1/128"]
    ca_file: ""                        # peer_cert only
  client_credentials:
    audience: auth1-services
    token_ttl: 5m                      # at most 15m
    clients:
      - id: billing
        jwks_file: /config/clients/billing.jwks.json   # or jwks_uri
  callers:
    - identity: spiffe://cluster.local/ns/example/sa/billing
      scopes: [tokens:introspect]
rate_limits:
  global_ip:          { limit: 600, window: 1m }
  sign_in_ip:         { limit: 30, window: 5m }
  registration_ip:    { limit: 5, window: 1h }
  reset_ip:           { limit: 10, window: 1h }
  reset_account:      { limit: 3, window: 1h }
  send_ip:            { limit: 20, window: 1h }
  verify_ip:          { limit: 30, window: 1h }
  resume_ip:          { limit: 10, window: 1h }
  token_client:       { limit: 60, window: 1m }
  factor_failures:    { limit: 10, window: 1h }
  sign_in_failures:   { threshold: 5, first_delay: 1s, max_delay: 15m }
  sms_budget_per_hour: 0               # required (> 0) when any SMS method is configured
events:
  exchange: auth1.events
  source: /auth1
outbox:
  poll_interval: 200ms
  batch_size: 100
  max_attempts: 20
  publish_timeout: 5s
database: { dsn_file: /secrets/db/dsn, max_conns: 20, acquire_timeout: 2s }
redis:    { address: redis:6379, prefix: "auth1:", password_file: "", tls: "" }   # tls: verify | mesh; empty: verify, outside development (§3.1)
amqp:     { url_file: /secrets/amqp/url }
retention:
  expired_registrations: 168h
  closed_challenges: 720h
  revoked_sessions: 2160h
  idempotency_keys: 24h
  published_outbox: 168h
  audit_client_details: 2160h
telemetry:
  otlp_endpoint: ""                    # OTLP/HTTP collector base URL; empty: no trace export
  otlp_tls: ""                         # verify | mesh; empty: verify, outside development (§3.1)
  service_name: auth1
  metrics_listen: ":9090"              # internal listener for /metrics; never behind the public edge
```

### 3.1 Validation

`auth1 serve` and `auth1 config check` refuse to start on any of:

- a missing required value: issuer, at least one client, the identifier policy, and every key file;
- a value below its floor, outside `development`:

| Setting | Floor |
|---|---|
| `tokens.access_ttl` | ≤ 15m |
| `tokens.refresh_reuse_grace` | ≤ 60s |
| `passwords.min_length` | ≥ 8 |
| `passwords.max_length` | ≥ 64 |
| `passwords.argon2.memory` | ≥ 19MiB |
| `passwords.argon2.iterations` | ≥ 2 |
| `otp.length` | ≥ 6 |
| `otp.ttl` | ≤ 10m |
| `otp.max_attempts` | ≤ 5 |
| `mfa.totp.skew_steps` | ≤ 2 |
| `links.reset_ttl` | ≤ 2h |
| `service_auth.client_credentials.token_ttl` | ≤ 15m |

- a negative duration, size or count anywhere; or zero for `tokens.access_ttl`, `links.reset_ttl`,
  `service_auth.client_credentials.token_ttl` or `otp.max_attempts`, whose floors are only upper
  bounds, or for `database.max_conns` or `database.acquire_timeout`, where zero would mean an
  unbounded pool or no wait for a connection, or for any `passwords.argon2` setting, where zero
  would mean no hash, no hashing slot or no wait for one. These apply in every environment;
- zero for the `limit` or `window` of a `rate_limits` window (every key but `sign_in_failures` and
  `sms_budget_per_hour`), where a zero limit would refuse every request and a zero window would
  count none. This applies in every environment;
- with a client that has `otp` in its `first_factors`, an `mfa.sign_in_flow_ttl` below `otp.ttl`, so that
  the flow would end before its code; or no identifier type with `sign_in: true` that the client's
  `otp_channel` reaches, so that nobody could use it. These apply in every environment;
- a `flows.phone_change_ttl` below `otp.ttl`: the change would end before its first code; or, with
  an email type and `identifier_changes.confirm_old_email: required`, a `rate_limits.send_ip.limit`
  of 1: an email change counts two sends (TDD-02 §7.1), so every one would be refused. These apply
  in every environment;
- zero for `outbox.poll_interval`, `batch_size`, `max_attempts` or `publish_timeout`, or a
  `publish_timeout` above 20 s, which with the outcome write would outlast the event relay's 30 s
  lease (TDD-06 §3.1). This applies in every environment;
- a `retention` value that would break what reads the rows (TDD-01 §5). These apply in every environment:
  - zero for any key;
  - `audit_client_details` below 24 h, or `idempotency_keys` below 1 h. Nothing reads the rows for
    that long, but what they hold cannot be brought back: `90s` written for 90 days would clear
    the whole audit at the first run, and forget a key while its caller still retries;
  - `expired_registrations` or `closed_challenges` below 1 h, the send window of L-7, or below
    `otp.cooldown` (L-9): the send limits count the rows these purges delete (TDD-07 §5);
  - `closed_challenges` below `rate_limits.reset_account.window` (L-6);
  - `published_outbox` below 24 h, a notice's life, or below `links.verification_ttl`,
    `links.reset_ttl`, `links.invitation_ttl` or `otp.ttl`: the resolver finds a message through its
    published row (TDD-06 §6);
- `passwords.min_length` above `passwords.max_length`, which would refuse every password. This
  applies in every environment;
- `passwords.argon2` beyond what a stored hash may carry (TDD-03 §1.3): `memory` above 1GiB or
  not a whole number of KiB, `iterations` or `parallelism` above 16; or `memory` below Argon2's
  own 8KiB per lane of `parallelism`. These apply in every environment;
- `delivery.adapter: capture` or no `service_auth.mode` outside `development`;
- an `http.trusted_proxies` entry that is not a CIDR; outside `development`, one with a /0 prefix,
  which would trust every peer and let any client choose its own address (TDD-07 §1);
- a role of `roles.catalog` that does not match the contract's `Role` pattern, which no request
  could name (TDD-05 §6); a client role outside the catalog; a client with `self_registration: true` and no
  `default_roles`, whose completed registrations would hold no role and could never sign in
  (`ROLE_NOT_PERMITTED`, TDD-02 §3). These apply in every environment;
- a client origin that is not exactly a scheme and host, or that is not `https` outside
  `development`; a service client's `jwks_uri` that is not an absolute URL, or not `https`
  outside `development`;
- with `service_auth.mode` `client_credentials` or `both`, a
  `service_auth.client_credentials.audience` equal to a client's `audience`, to
  `tokens.self_audience` or, when that is empty, to `http.issuer` (SDD D-13: neither kind of token
  may pass for the other); a repeated service client `id`; a service client with no
  `service_auth.callers` entry for its id, which could never be granted a scope; a `jwks_file` that
  is not a JWKS with a usable key (TDD-05 §2). These apply in every environment;
- a client with the id `invitation`, the word `registered_via` and `account.registered` use for an
  invited account. This applies in every environment;
- a `locales.default` that is not in `locales.allowed`;
- a `bootstrap.emails_file` with a line that is not an address the email policy accepts, naming the
  line and never its value; or, when it has an address, no `email` identifier type, an empty
  `bootstrap.roles` or a role outside the catalog, or no client that has a `link_base_url` and allows
  every bootstrap role (TDD-02 §8.1). These apply in every environment;
- an SMS method configured with `sms_budget_per_hour: 0`;
- with `delivery.adapter: direct`:
  - no `templates_dir`, or a directory whose templates do not load (TDD-06 §8.2);
  - `smtp.port` outside 1 to 65535;
  - `smtp.username` without `smtp.password_file`, or the reverse;
  - with `smtp.host` set, an `smtp.from` that is not an address;
  - outside `development`, an `sms.url` that is not `https`;
  - no transport (`smtp.host` for email, `sms.url` for SMS) for a channel that an identifier type uses; a phone type with an empty `calling_codes` needs none, but without `sms.url` start-up warns, since phones verified before are still told of a support change (TDD-02 §7.2);
  - a configured `password_file` or `token_file` that cannot be read or is empty.

  These apply in every environment unless stated. Secret files and the URL's credentials never appear in an error or a log line;
- a keyring with zero or several `active` keys;
- an `http.listen` that is not `host:port` with a port from 1 to 65535; an `http.base_path` that is
  not empty and not `/segment[/segment…]`, each segment of letters, digits, `-`, `.`, `_` or `~`
  and not `.` or `..`. These apply in every environment.
- outside `development`, a `database.dsn_file` DSN that allows a connection without TLS, or to a server
  whose certificate is not verified: `sslmode` `disable`, `allow`, `prefer` or `require`, or no `sslmode`
  (which means `prefer`). `verify-full` is the one to use. `verify-ca` is accepted, but takes any host's
  certificate from the CA, so it is only for a CA of the database's own; `require` with an `sslrootcert`
  means the same. `serve` and `migrate` check this when they open the pool; the DSN itself never appears
  in an error or a log line.
- outside `development`, an `amqp.url_file` that is empty or whose URL is not `amqps://`. As for
  the DSN, `serve` checks this when it builds the publisher; the URL never appears in an error or
  a log line. In `development` an empty file turns the event relay off with a warning: events wait
  in the outbox.
- a `telemetry.metrics_listen` that is not `host:port` with a port from 1 to 65535, or that equals
  `http.listen`; a `telemetry.otlp_endpoint` that is not an absolute `http` or `https` URL, or that
  has a query or fragment; an empty `telemetry.service_name`. These apply in every environment.
- a `redis.tls` or `telemetry.otlp_tls` that is not `verify`, `mesh` or empty, in every environment; and an
  `http` `telemetry.otlp_endpoint` where `telemetry.otlp_tls` asks for TLS:

| Value | The connection |
|---|---|
| `verify` | TLS 1.2 or later, with the certificate verified against the system roots and the host's name |
| `mesh` | As the address says: plain to Redis, `http` or `https` to the collector. The deployment states that something else encrypts it, a mesh or a sidecar on the same host |
| empty | `verify`; in `development`, as `mesh` |

  A private authority is added to the system roots by `SSL_CERT_DIR`, the directory that holds its PEM file: the
  image's own roots are a file, which is still read. A Redis whose certificate fails, or that speaks no TLS, does not stop auth1: the `redis` readiness check fails, and the
  limits fail open (TDD-07 §8).

## 4. Secrets

| File | Holds | Rotation |
|---|---|---|
| `keys.keyring_file` + PEMs | Signing keys | §6.1 |
| `encryption.keyring_file` | Field-encryption keys | §6.3 |
| `encryption.blind_index_key_file` | Blind-index key | Rare, with every replica stopped; `auth1 crypto rebuild-bidx` (TDD-01 §3.2) |
| `encryption.mac_key_file` | MAC key of OTPs, recovery codes and the request hashes of idempotency keys | Rotate between batches: open OTPs fail and are resent; a service that repeats a write of the last 24 h gets `IDEMPOTENCY_KEY_REUSED`; recovery codes must be regenerated, so effectively never |
| `encryption.device_cookie_key_file` | Device-cookie MAC | Rotating it makes every device untrusted once |
| `passwords.pepper_keyring_file` | Pepper keys | Add, activate; old hashes rehash at sign-in; remove the old key when no hash uses it |
| `database.dsn_file`, `amqp.url_file`, `redis.password_file`, SMTP and SMS files | Credentials | By the platform |

Key files are 32 random bytes, base64. Mounted secrets are re-read on change where the SDD says so
(keyrings); the others are read at start-up. How long each may be used, and what for, is in the
[inventory of keys](../security/inventories.md#1-keys).

## 5. Observability

### 5.1 Logs

JSON, one object per line, via `log/slog` (replacing Logrus). Fields: `ts`, `level`, `msg`,
`service`, `version`, `trace_id`, `span_id`, `request_id`, `account_id`, `client_id`, `caller`,
`event`, `error`.

- **Redaction** is applied by the handler. It covers `Authorization`, `Cookie`, `Set-Cookie`, and any key named `password`, `code`, `token`, `secret`, `email`, `phone`, `value`, `handle`, `recovery_code`.
- Identifier values are never logged, not even masked.
- Request logs record method, route pattern (not the raw path), status and duration.
- Where the logs are kept, for how long and who reads them: the [inventory of logs](../security/inventories.md#3-logs).

### 5.2 Metrics

| Metric | Type | Labels |
|---|---|---|
| `auth1_sign_ins_total` | counter | `client`, `step` (`first_factor`, `second_factor`, `enrolment`), `result` (`ok`, `restricted`, `invalid`, `delayed`, `pending`, `role`, `mfa_required`, `enrolment_required`) |
| `auth1_refresh_total` | counter | `client`, `result` (`ok`, `grace`, `reuse`, `invalid`) |
| `auth1_registrations_total` | counter | `client`, `stage` (`started`, `completed`, `expired`) |
| `auth1_challenges_total` | counter | `purpose`, `result` (`sent`, `verified`, `wrong`, `exhausted`, `expired`) |
| `auth1_second_factor_total` | counter | `kind` (`totp`, `rcode`), `result` |
| `auth1_resolver_requests_total` | counter | `result` (`ok`, `partial`, `denied`) |
| `auth1_outbox_age_seconds` | gauge | `destination` |
| `auth1_outbox_parked` | gauge | `destination` |
| `auth1_introspections_total` | counter | `caller`, `active` |
| `auth1_service_calls_denied_total` | counter | `caller`, `scope` |
| `auth1_hash_duration_seconds` | histogram | — |
| `auth1_hash_queue_seconds` | histogram | — |
| `auth1_hash_rejected_total` | counter | — |
| `auth1_db_pool_wait_seconds` | histogram | —. The wait of each statement or transaction for a connection of the pool (`database.max_conns`), with the time to open one. One that ends at `database.acquire_timeout`, and answers `503`, is included; one that the caller gave up is not. The pool of the readiness check, and the connections that the relay and the jobs keep, are not in it |
| `auth1_rate_limited_total` | counter | `rule` |
| `auth1_rate_limiter_errors_total` | counter | — |
| `auth1_sms_sent_total` | counter | —. SMS messages the delivery adapter accepted |
| `auth1_sms_budget_remaining` | gauge | —. What is left of this hour's SMS budget, read every 15 s; absent with `sms_budget_per_hour: 0` |
| `auth1_sms_budget_limit` | gauge | —. The hour's whole budget, recorded with what is left of it; absent with `sms_budget_per_hour: 0` |
| `auth1_expired_flow_age_seconds` | gauge | —. How long ago the oldest flow still open expired, 0 without one, read by every replica every 15 s |
| `auth1_dependency_up` | gauge | `dependency` (`postgres`, `keyring`, `redis`, `broker`). 1 while its readiness check (§8) passes, else 0, checked by every replica every 15 s; `broker` is absent where the relay of events is off |
| `auth1_jwks_keys` | gauge | `state` |
| `auth1_signing_key_problem` | gauge | `problem` (`file_invalid`, `not_promotable`). 1 while the last read of the keyring has the problem, else 0. `file_invalid` is set at each poll, `not_promotable` at each that reaches the database (TDD-04 §5.2) |
| `auth1_keyring_invalid` | gauge | `keyring` (`fields`, `pepper`). 1 while the last read of that file (§4) failed or found it invalid, else 0. It starts at 0, since an invalid file stops the start, and is set at each poll, every 30 s, whether or not the content changed |
| `auth1_job_last_success_timestamp` | gauge | `job_name`: not `job`, the label Prometheus gives every series it scrapes |

Plus the standard HTTP server metrics (OpenTelemetry semantic conventions), with `http.route`. The
buckets of `http.server.request.duration` include 0.2, 0.3 and 0.5 s, the thresholds of the SLIs (§5.4).

**What counts.** An outcome is counted once, after the transaction that decided it committed: one
rolled back, or answered again from a stored idempotent response, counts nothing. A wrong code
counts once its failure is stored. A request that fails (5xx) counts as no outcome.

- `client` is a configured client's id. A request that names another, or a handle, link or token that matches nothing, has no client and is not counted.
- **Sign-ins.** One per step answered. A registration's completion counts as a password first factor, as it does in TDD-02 §3: what its sign-in decides, not a refusal of the completion itself. `ok` is a full session; `restricted` a restricted one, or the refusal `ACCOUNT_RESTRICTED`; `invalid` a wrong or unknown credential, or a code that is wrong, used or expired; `delayed` the throttle of TDD-07 §4 or the failure limit L-11; `pending` is `REGISTRATION_INCOMPLETE`; `role` is `ROLE_NOT_PERMITTED`. `pending`, `mfa_required` and `enrolment_required` exist for `first_factor` alone. A request for a sign-in code is not a sign-in, and a refusal before the credential is looked at (validation, `Origin`, the per-IP limits, bot defence) is not counted here.
- **Refreshes.** `grace` is a rotated token answered again within the window, `reuse` one presented after it, `invalid` any other refusal of a token whose session is known.
- **Registrations** include invitations, on the client of their flow: `started` when the flow opens, `expired` when the job expires the pending account.
- **Challenges.** `sent` counts messages, so a resend counts again. `wrong` is a wrong code that leaves tries, `exhausted` the one that takes the last. A resume code is a try at each open candidate (TDD-02 §4). `expired` is a challenge whose time had passed when it was closed: by the job, by a new one that replaces it, or with its flow.
- **Second factors.** `result` is `ok` or `invalid`: each TOTP or recovery code checked, at sign-in, reauthentication and reset. A code that confirms a new factor is not one, nor is a code sent by SMS.

**Fresh start.** Every counter above starts at 0 for each combination of label values it can have,
except `auth1_introspections_total` for a caller without `tokens:introspect`: `increase()` does not
see the first increment of a series that was not there. A histogram has no series before its first value.

### 5.3 Traces

OpenTelemetry SDK, OTLP export. Spans per request, per use case, per database transaction and per
outbound call. Attributes never include identifier values or secrets. The incoming `traceparent` is
continued, and the outbox stores it so the relay's spans link to the request.

### 5.4 SLIs and alerts

**SLIs** (99.9% monthly): the share of sign-in, refresh and JWKS requests answered without a 5xx and
within 500 ms, 300 ms and 200 ms.

The sign-in requests are `POST` on `/v1/sessions`, `/v1/sessions/otp`, `/v1/sessions/otp/verify` and
`/v1/sessions/mfa`, the refresh requests `POST` on `/v1/sessions/refresh`, and the JWKS requests `GET` on
`/.well-known/jwks.json`, under any base path. A 4xx in time is a good answer. The rules select the
`otel_scope_name` of auth1, since other services expose the same metric.

`deploy/prometheus/` holds the rules: `recording.rules.yaml` for the SLIs and
`alerts.rules.yaml` for the alerts, tested by `promtool test rules` with a firing and a non-firing
case for each. They expect a scrape at least every 30 s and every replica in one Prometheus. They
have no labels of a deployment: where one Prometheus scrapes several, add a selector.

| Alert | Rule | Condition *(cfg thresholds)* | Runbook |
|---|---|---|---|
| SLO burn | `Auth1SLOBurnFast`, `Auth1SLOBurnSlow` | > 14× over 1 h, or > 6× over 6 h, for any SLI | §6.8 |
| Delivery outbox age | `Auth1DeliveryOutboxAge` | > 30 s | §6.5 |
| Event outbox age | `Auth1EventOutboxAge` | > 5 min | §6.5 |
| Parked rows | `Auth1OutboxParked` | `auth1_outbox_parked > 0` | §6.5 |
| Refresh reuse | `Auth1RefreshReuse` | the last hour's > 3× the hourly average of the last 7 days, and at least 5 | §6.9 |
| Denied service calls | `Auth1ServiceCallsDenied` | any increase | §6.10 |
| Key not promotable | `Auth1SigningKeyNotPromotable` | `auth1_signing_key_problem{problem="not_promotable"}` is 1 on any replica | §6.1 |
| Signing keyring invalid | `Auth1SigningKeyringInvalid` | `auth1_signing_key_problem{problem="file_invalid"}` is 1 on any replica | §6.1 |
| Field keyring invalid | `Auth1FieldKeyringInvalid` | `auth1_keyring_invalid{keyring="fields"}` is 1 on any replica | §6.3 |
| Pepper keyring invalid | `Auth1PepperKeyringInvalid` | `auth1_keyring_invalid{keyring="pepper"}` is 1 on any replica | §6.4 |
| No key can sign | `Auth1NoSigningKey` | `auth1_dependency_up{dependency="keyring"}` is 0 on any replica for 1 min | §6.1 |
| Service down | `Auth1Down` | no replica exposes `auth1_dependency_up` for 2 min | §6.15 |
| PostgreSQL down | `Auth1PostgresDown` | `auth1_dependency_up{dependency="postgres"}` is 0 on any replica for 1 min | §6.16 |
| Redis down | `Auth1RedisDown` | `auth1_dependency_up{dependency="redis"}` is 0 on any replica, or limiter errors > 0, for 5 min | §6.6 |
| Expiry job stalled | `Auth1ExpiryJobStalled` | `auth1_expired_flow_age_seconds` > 1 h | §6.11 |
| Job stalled | `Auth1JobStalled`, `Auth1JobNeverSucceeded` | the newest `auth1_job_last_success_timestamp` of a periodic job (§7), over all replicas, is older than 3 of its intervals and 1 h, or absent as long | §6.14 |
| Hashing saturated | `Auth1HashingSaturated` | `auth1_hash_rejected_total` rate > 0 for 5 min | §6.12 |
| SMS budget | `Auth1SMSBudgetLow`, `Auth1SMSBudgetExhausted` | remaining < 10% of `auth1_sms_budget_limit`, or exhausted | §6.7 |

- **Service down and PostgreSQL down** need their own alerts. A replica that is not ready gets no requests, so the SLO alerts lose their input within seconds; the gauges read from the database keep their last value; and with no replica left there is no series at all.
- **An invalid keyring** is critical though nothing fails yet: the running replicas keep the last valid one, and the next that starts does not. The log line `keyring reload failed` comes once for each bad content, so it may be gone by the time someone looks.
- **SLO burn** has no floor: with few requests in the window, one failure is a high rate and raises it. A deployment with little traffic raises the threshold or adds a minimum of requests.
- **Hashing saturated** needs a refusal in every 2 min of the 5: a single burst does not raise it.
- **Refresh reuse** has a floor, since after a quiet week, or on a new deployment, the average is near 0 and one reuse would pass 3 times it.
- **Job stalled** waits longer than one interval before it fires: 5 min, or 75 min for an hourly job. When the leading replica stops, the newest timestamp left may be an old one, of a replica that led before; the new leader's first run comes at most an interval later. Bootstrap is not periodic, and has no alert.

Every alert has a `runbook` annotation, the path of a file named in §6.

## 6. Runbooks

Each is a short procedure kept in `docs/runbooks/`, in the file named here; its [index](../runbooks/README.md) has the alerts and the commands they share. `test/deploy` holds them to this list, the alerts, the commands, the metrics, the log messages and the schema. In outline:

1. **Signing-key rotation.** (`signing-key-rotation.md`) Add the key as `next`; wait `min_publish_before_use`; set it `active` and the old one `retired`; after access TTL + 5 min, remove the old key from the file. Setting a key `active` before the wait is over raises the "Key not promotable" alert until the wait ends (TDD-04 §5.2); that is expected, and the previous key keeps signing. Without a previous key, as on a new database, no replica is ready until then, and "No key can sign" is raised too: `auth1 keys force-activate` ends the wait.
2. **Signing-key compromise.** (`signing-key-compromise.md`) Add the new key as `active`; `auth1 keys force-activate`; remove the compromised key; `auth1 sessions revoke-all --confirm all-accounts`; tell relying services to refresh their JWKS. Where auth1 accepts service tokens, the key also forges those, with any scope and without a session: only its removal ends that.
3. **Field-key rotation.** (`field-key-rotation.md`) TDD-01 §3.1. "Field keyring invalid": restart nothing, and correct the file or put the last valid one back; the replicas read it by themselves.
4. **Pepper rotation.** (`pepper-rotation.md`) §4. "Pepper keyring invalid": as for the field keyring.
5. **Outbox backlog or parked rows.** (`outbox-backlog.md`)
6. **Redis down.** (`redis-down.md`)
7. **SMS budget exhausted, or suspected toll fraud.** (`sms-budget.md`)
8. **SLO burn.** (`slo-burn.md`)
9. **Refresh-reuse spike.** (`refresh-reuse.md`)
10. **Denied service calls.** (`denied-service-calls.md`)
11. **Expiry job stalled.** (`expiry-job-stalled.md`)
12. **Hashing saturated.** (`hashing-saturated.md`)
13. **Point-in-time restore.** (`point-in-time-restore.md`) Restore, with every replica stopped; run migrations. If the field key was rotated since that point, put the old key back in the keyring as `decrypt` and run `auth1 crypto reencrypt` again (TDD-01 §3.1). If the blind-index key was, run `auth1 crypto rebuild-bidx` before any replica starts (TDD-01 §3.2). Check `signing_keys` against the keyring: a key added since that point waits again, and `auth1 keys force-activate` ends the wait. Run `auth1 sessions revoke-all --confirm all-accounts`, also before any replica starts, or sessions revoked since work again. Then start the replicas and repeat every status change, role change, closure and `auth1 accounts erase` made since, from the damaged cluster's audit log if it can be read, else from the operators' own record: the restored audit log lacks them, and an account that the restore reopened is closed again first, through the API. Addresses went back too, and an address that its owner gave up can reset the password again, so accounts that changed one since are suspended until support has restored it and, still suspended, their owner has reset the password; links used or cancelled since work again until they expire. Account versions went back too, so consumers of events read the accounts again from the directory. Announce that people must sign in again.
14. **Job stalled.** (`job-stalled.md`) The error logs `job run failed` and `retention kind failed` name the cause. For the partition job, act before the last partition's month ends: without one, no audit row can be written, and the requests that write one fail.
15. **Service down.** (`service-down.md`) No replica is scraped: none runs, or the scrape is broken. A replica that does not start says why in its last log line; an invalid configuration or keyring is the usual cause.
16. **PostgreSQL down.** (`postgres-down.md`) Replicas come back by themselves once it answers.

## 7. Jobs

| Job | Every | Leader | Does |
|---|---|---|---|
| Relay (events, deliveries) | `poll_interval` / notify | No (`SKIP LOCKED`) | TDD-06 §3 |
| Flow expiry | 1 min | Yes | TDD-02 §2.5 |
| Successor erasure | 30 s | Yes | TDD-04 §3 |
| Purge | 1 h | Yes | TDD-01 §5 |
| Audit detail clearing | 1 h | Yes | Null `auth_audit.ip`, `user_agent` past `retention.audit_client_details`; `sessions.user_agent` as long after `last_used_at` (TDD-01 §5) |
| Audit partitions | 1 h | Yes | Create the partitions of this month and the next 2 that are missing, waiting at most 2 s for the lock (TDD-01 §4.1) |
| Keyring sync | 30 s poll | No | TDD-04 §5.2 |
| Bootstrap | Start-up | Yes | TDD-02 §8.1 |

**Leader election.**
- Each leader-elected job holds a session-level `pg_try_advisory_lock(<class>, <job id>)` on a dedicated connection, one per instance for all its jobs. The class is "jobs" in ASCII, so the two-key lock never meets the migrator's.
- A lost connection loses the lock, and another replica takes over at its next tick: a job's interval is also how long it waits after a failure, or after a start at which the old leader still held the lock. So the partition job runs every hour, though a month passes between two partitions: daily, and with a deployment every day, it might never run. With no partition missing it takes no lock on `auth_audit`. The leader checks it still holds the lock before each run, and during a run every 5 s, cancelling the run when it does not; a write a run had in flight re-checks under its row locks, so a short overlap with the next leader changes nothing twice.
- A job that runs once, at start-up, is tried again when it fails: after 5 s, then twice as long each time, up to 5 minutes, until it succeeds.
- A run never overlaps the job's previous run: ticks missed while a run is going are dropped.
- Every job records `auth1_job_last_success_timestamp`.

## 8. Deployment

- **Replicas and scheduling:** at least 2 replicas, anti-affinity across nodes, a `PodDisruptionBudget` of `maxUnavailable: 1`.
- **Resources:** CPU request 1, limit 2. Memory, request and limit alike, follows from `passwords.argon2`:
  - `GOMEMLIMIT` = 256 MiB + `max_concurrent × argon2.memory`: what auth1 and the hashes under way use.
  - The container's limit = `GOMEMLIMIT` + `argon2.memory` + 64 MiB. Go collects garbage harder near its
    limit, but may go past it by about one hash, whose memory is allocated in one piece. The 64 MiB are for
    what Go does not count.

  With the defaults these are 512 and 640 MiB. Without `GOMEMLIMIT`, Go lets the memory of finished hashes
  pile up to as much again as is in use before it collects, and a replica under load is killed.
- **Probes:** `/livez` (liveness), `/readyz` (readiness). `/readyz` pings PostgreSQL over one
  connection of its own, outside the `database.max_conns` pool, so a pool whose connections are
  all busy does not fail it. The relay's `LISTEN` (TDD-06 §3.3) holds one more, and the jobs'
  leader locks (§7) one more, so each instance opens at most `max_conns` + 3 connections.
- **Stopping:** on SIGTERM, `/readyz` fails for 5 s, requests in flight get 15 s (the write timeout of TDD-07 §7), then telemetry gets 5 s to flush. At most 25 s, within the default `terminationGracePeriodSeconds` of 30 s.
- **First deployment:** on a new database no signing key may sign until it has been published for
  `keys.min_publish_before_use` (TDD-04 §5.2), and no replica is ready until then, so a
  Deployment's `progressDeadlineSeconds` is above that wait.
- **TLS:** auth1 serves plain HTTP. The proxy in front ends TLS (1.2 or later), redirects no API
  request from HTTP to HTTPS but refuses it, and sets `Strict-Transport-Security` with a `max-age` of
  at least one year on the public host. Whether it covers the subdomains is the host's decision. The
  other response headers are auth1's (TDD-04 §4.3).
- **Environment:** Kubernetes' service links are off (`enableServiceLinks: false`). For a Service
  named `auth1` they would add variables such as `AUTH1_PORT`, which auth1 reads as overrides (§3)
  and refuses.
- **Migrations:** a pre-deploy job runs `auth1 migrate up`, and `auth1 config check` runs before it.
- **Image:** distroless, non-root, read-only root filesystem. Secrets are mounted read-only, as
  directories: a file mounted alone (`subPath`) never changes, so a rotated keyring would not arrive.
- **Reproducible:** the same commit, version, base images and BuildKit give the same image, byte for byte. So
  anyone can build a release again and compare its digest with the published one. `scripts/release-image.sh`
  is that build, on a machine of any architecture: for `linux/amd64` alone, every time in it the commit's
  (`SOURCE_DATE_EPOCH`, `rewrite-timestamp`), the commit stamped by its full id, and BuildKit pinned by digest.
  The bill of materials and the provenance (§10.2) are attached beside the image and are no part of it. An
  image of `make image` has a digest of its own, and is for the processor of the machine that builds it: developers
  on arm64 run auth1 and the local stack natively. So the `Dockerfile` and the stack name no architecture.

## 9. Testing

| Level | Tooling *(guideline)* | Scope |
|---|---|---|
| Unit | Go `testing`, table-driven; native fuzzing | Domain state machines (every cell of SDD §8.1); policies; normalisers, the XFCC parser, the PHC parser and cookie codecs (fuzzed) |
| Repository | `testcontainers-go` with PostgreSQL 18 | Every query; partial unique indexes; conditional updates; the relay claim under concurrency |
| API | A request/response validator against `api/openapi.yaml` (`pb33f/libopenapi-validator`, which handles OpenAPI 3.1) | Every endpoint's success and error shapes |
| Contract | `oasdiff`, `test/specdiff`, the AsyncAPI CLI | Breaking changes of both contracts, and their versions; event examples valid |
| End to end | The built image in the stack of `deploy/compose` (PostgreSQL, Redis, RabbitMQ, a fake notification service), driven over HTTP from outside; `make e2e` | SDD §15 acceptance cases |
| Load | k6, in a stack of its own with the limits of `deploy/k8s`; `make load`, `make load-hash`, `make load-smoke` | Sign-in, refresh and JWKS at the target throughput; Argon2id tuning (SDD O-3) |
| Security | `govulncheck`; ZAP, active and signed in, over every operation of the contract; `make zap` | Dependency and HTTP hygiene |

Every invariant (SDD §11) has at least one test that would fail if its enforcement were removed.

Every acceptance case T-n of SDD §15 has one test `TestT<n>…` in `test/e2e`. `TestTraceability`, which
runs with the unit tests, reads the table and fails when a case has no test, a test has no case, or a
test is empty or can be skipped. The suite's files have the build tag `e2e`; CI vets and lints them with
it. The tests use SQL only to set a case up (an expiry made past, a row copied) and to read what no API
shows; the binary has no hook for them.

A ZAP baseline scan spiders links, and a JSON API has none, so ZAP is given the contract with live values
as examples (`test/zap`). The scan fails unless every operation succeeded once and was then attacked past
the rate limits and the credential checks, on an alert of Low risk or above that `test/zap/rules.yaml`
does not ignore with a reason, on an error or a panic in auth1's log, when auth1 did not live through it,
and when one of ZAP's active rules did not complete. That file also names, with the reason, an operation
that can succeed only once and so is not attacked (sign-out). The scanned stack's
configuration alone (`test/zap/config.yaml`) raises the limits, per IP, per account and per code, and the
lifetimes of tokens and flows, so that they do not end the scan's requests first.

**Load.** `test/load` runs k6 at the rates and latency limits of SDD §5 against several replicas. The
requests start at a fixed rate, however slow the answers are, and a run fails on a latency over its
limit, on any wrong answer (a fast `429` or `503` is one), on a request that k6 could not start in time,
and on a replica that stopped or was killed for memory. The limits of TDD-07 keep their defaults: each
request has a client address of its own. The stack is not the one of the e2e suite, which hashes with
the 19 MiB floor. A result counts only from a machine like production's; `test/load/README.md` has the
method and the commands.

`docs/security` has the review against OWASP ASVS 5.0 Level 2 and the threat model of SDD §12, and how to
repeat it. `test/security` checks its form: every requirement once, with a status and its evidence.

## 10. CI

On every pull request:
- `go vet`, `golangci-lint` and `govulncheck`
- unit, repository and API tests
- migrations up and down on an empty database
- the contracts against the newest release (`make spec-diff`, below); AsyncAPI validation
- the layering check (§2)
- `auth1 config check` on the example configuration
- in jobs of their own: the image, run non-root and read-only; what a release does with it, without
  publishing it (`make check-release`, §10.2); the local stack, brought up from
  nothing to ready, with a registration code read through the fake notification service; and the
  Kubernetes manifests, with `kubeconform`; and the alert rules, with `promtool`
- the whole e2e suite, in a workflow of its own that can also be started by hand; a failure keeps the
  containers' logs
- the load test's scripts at a few requests a second (`make load-smoke`), beside the e2e suite. It judges the
  answers and no latency, since a shared runner proves none
- the ZAP scan (§9), in a workflow of its own, which keeps ZAP's report

**The contracts against the newest release.** `scripts/spec-diff.sh` takes the newest `vX.Y.Z` tag of
`origin`, never a pre-release, and fails on a breaking change as SDD §10 defines it, or on a change that did
not raise `info.version`. `oasdiff` compares `api/openapi.yaml`, its webhook included, with four of its rules
made stricter: it lets an optional field go. A new error code or reason for refusing a password passes, since
the contract lists them in `x-extensible-enum`. `test/specdiff` fails one that goes, which `oasdiff` does not
report, and compares `api/asyncapi.yaml` and both versions.
Of an event it compares each field's keywords and calls any change of one breaking, though it may only be
tighter. An event's old `dataversion` may go when the newest release published a later one beside it. With no
release tag the check passes and says so. Anything else that keeps it from comparing, such as an unreachable
`origin` or a release without the contracts, fails it.

On a release tag: §10.2.

### 10.1 Dependencies

A dependency is a Go module, the Go toolchain with its standard library, or an image that a Dockerfile or
the local stack names. A known vulnerability in one is fixed within:

| Severity | Limit |
|---|---|
| Critical or high, or not rated | 7 days |
| Medium or low | 30 days |

- The time runs from the day a fixed version can be had, and ends when the fix is on `master` and, once 1.0
  is out, in a release. The severity is the one in the GitHub advisory or, for an image, its publisher's.
- For a module and the standard library only a vulnerability that auth1's code reaches counts, as
  `govulncheck` judges it. With no fixed version, or one that cannot be taken in time, the finding goes into
  `docs/security/README.md` with what is done instead.
- Any other update is taken or refused within 30 days of its proposal.

**How one is noticed.** `govulncheck` runs on every pull request, on every push to `master` and once a day,
so that a vulnerability published in a quiet week fails a run. It has no severities, so a failure is held to
7 days until someone has read the advisory. Dependabot proposes updates every week: modules, actions, and the
tags and digests of images. Nothing scans the images: auth1's own has only the binary on a distroless base,
whose new digest is how its fixes arrive.

**What Dependabot does not read** is looked at when a release is prepared, and sooner for a vulnerability:
the `go` line of `go.mod`, raised with the `golang` image; the tools pinned in `Makefile`, `scripts` and the
workflows (`govulncheck`, `golangci-lint`, the AsyncAPI CLI, and the images of Prometheus, BuildKit, skopeo, Syft
and the registry; another BuildKit may give the same commit another digest); and a new major version of
PostgreSQL, which needs a decision. The test images of `internal/testing` follow their major version by tag.

### 10.2 Releases

`CHANGELOG.md` says what each part of a version means. A release is a tag `vX.Y.Z` on a commit of `master`,
after `vX.Y.Z-rc.N` on the same commit has rehearsed it. `.github/workflows/release.yml` runs on the tag:

1. `scripts/release-check.sh` refuses a tag of another form, a commit that is not on `master` or whose CI run
   there did not pass, and a version without an entry in `CHANGELOG.md`.
2. The e2e suite and the ZAP scan run at the tag.
3. The image is built twice, for `linux/amd64`, on an amd64 and on an arm64 machine, and the digests must be equal (§8).
4. That image is checked as `make check-image` does, and its bill of materials (SPDX) is written.
5. Only then does one job publish. It pushes the archive whose digest was checked, as
   `ghcr.io/<owner>/auth1:X.Y.Z`; attests the provenance and the bill of materials to that digest; and writes the
   GitHub release from the version's entry, with links to the SDD, the TDDs and the contracts at the tag.

- **Rights.** Every job but the last can only read. Every action in a release is pinned by its commit, and every
  tool image by its digest.
- **A published tag does not move.** The push refuses it, so a failed release is run again only for the same
  commit. A mistake gets the next version. There is no image tag `latest`.
- **A pre-release** is marked as one. It is never GitHub's latest release, nor the release that contracts are
  compared with.
- **Verifying an image.** `gh attestation verify oci://<image>@<digest> --repo <owner>/auth1` shows that the
  workflow of this repository built it. The release's notes have the whole command, with the tag. A deployment
  names the image by its digest.

The actions are in the workflow and the rest is in `scripts/`, so that `test/deploy` and `make check-release` test
it without a tag.

## 11. To be detailed

- The OpenAPI code generator, decided (SDD D-19, closes O-6): `oapi-codegen` v2 (from v2.8.1) generates the types and a strict Chi server interface into `internal/http/gen`, from `api/openapi.yaml` 3.1 unchanged. It supports the 3.1 constructs the contract uses (`webhooks`, `const`, `examples` arrays). `output-options.skip-prune` is on, because pruning does not follow references from `webhooks` and would drop their body schemas; the webhook, which auth1 sends, is also generated as an inbound receiver that nothing mounts. `oneOf` schemas become union types with accessors. Rejected: moving to 3.0.3, which would lose `webhooks` and `const` for no gain; `ogen`, which does not implement the `mutualTLS` scheme (`workload`) and brings its own router instead of Chi.
- **Required fields.** The generated binding does not enforce the contract's `required`. `gen.Routes` does, once for every operation but the token endpoint and before any handler runs (SDD §10): a middleware (`requireFields`) reads from the generated types which fields of the body are required, and takes a zero value for a missing one. Two tests walk the contract and fail when it requires a field that this cannot tell or does not reach: a number or a boolean, or a field inside an optional object, a list, a map or a `oneOf`. The one such case today, the second factor, is checked by its handlers. Rejected: validating requests with `libopenapi-validator`, which stays a tool of the tests, since it would check every request against the whole contract for this one rule; and a check in each handler, which most of them had left out.
- Dashboards.

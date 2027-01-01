# Inventories: keys, data and logs

What auth1 protects, with which key, and what it writes down about it. The design documents say how each
part works (SDD D-18, D-19, §14; TDD-01 §3, §5; TDD-03; TDD-04; TDD-08 §4, §5); this document puts them side
by side and adds the rules that belong to no single part. It is read again at each review
([README.md](README.md#doing-it-again)). `go test ./test/security` fails when a table, a binary column or a
file named by the configuration is missing here.

"The deployment" is whoever runs auth1: some rules are theirs to keep, and the tables say which.

## 1. Keys

### 1.1 The policy

It follows NIST SP 800-57 Part 1 Rev. 5. The periods are for a key's planned life; a key that may be known to
somebody else is replaced at once.

| Stage | Rule |
|---|---|
| Creating | By a cryptographic random generator, outside auth1, in the deployment's secret manager: 32 random bytes, or a P-256 or RSA key pair. Each deployment and each environment has its own. The keys in `testdata/example` are public and only for development |
| Giving out | As mounted files, readable by auth1 alone. Never in the configuration, an environment variable, an image, a log or the repository |
| Sharing | A key has one purpose. Its one holder is auth1, all of whose replicas count as one; nobody else gets a copy, other services included. A service client keeps its own private key, and auth1 only ever sees the public one |
| Using | auth1 never prints a key, sends it anywhere or writes it to the database |
| Replacing | At the end of the period in §1.2; when somebody who could read it leaves; at once when it may be known |
| Keeping | An old key stays only while something still needs it, and only to read or verify. The field keys also stay with the backups they open |
| Destroying | In the secret manager, once nothing needs the key. A private signing key is never kept as a record |

The periods are the deployment's to keep: auth1 does not measure a key's age.

### 1.2 Keys and credentials

"Period" is how long a key may protect something new.

| Key | Algorithm | May protect | Must not be used for | Period | How it is replaced |
|---|---|---|---|---|---|
| Signing keys, `keys.keyring_file` and its PEM files | ECDSA P-256 with SHA-256 (`ES256`), or RSA of at least 3072 bits with SHA-256 (`RS256`) | Access tokens, and service tokens where client credentials are on | Anything that is no token of this deployment. A token is signed, not encrypted: it must hold no personal data | 1 year (NIST: 1 to 3) | [signing-key-rotation.md](../runbooks/signing-key-rotation.md), [signing-key-compromise.md](../runbooks/signing-key-compromise.md) |
| Field keys, `encryption.keyring_file` | AES-256-GCM, a random 96-bit nonce | The encrypted columns of §2.2 | Passwords, and values that are searched or compared | 2 years (NIST: 2), or 2³² values if that comes first (§1.3) | [field-key-rotation.md](../runbooks/field-key-rotation.md) |
| Blind-index key, `encryption.blind_index_key_file` | HMAC-SHA-256 | The indexes of identifier values | Codes, tokens, or anything that must be read back | None (§1.3) | With every replica stopped: `auth1 crypto rebuild-bidx` (TDD-01 §3.2) |
| MAC key, `encryption.mac_key_file` | HMAC-SHA-256 | One-time codes and recovery codes | Passwords, whose hash must be slow | None (§1.3) | Open codes fail and are sent again; everybody needs new recovery codes (TDD-08 §4) |
| Device-cookie key, `encryption.device_cookie_key_file` | HMAC-SHA-256 | The device cookie | Signing in: the cookie only chooses a throttle | 2 years (NIST: 2) | Replace the file and restart: every device is unknown once |
| Pepper keys, `passwords.pepper_keyring_file` | HMAC-SHA-256, before Argon2id | Passwords | Anything else | 2 years (NIST: 2), and then to verify old hashes alone (§1.3) | [pepper-rotation.md](../runbooks/pepper-rotation.md) |
| TOTP secrets, one an account, in the database | HMAC-SHA-1, as RFC 6238 and the authenticator apps have it ([accepted](README.md#accepted-risks)) | One account's codes | Anything else | While the account uses it | By its owner, or by support's reset |
| Service clients' public keys, `service_auth.client_credentials.clients.jwks_file` or `jwks_uri` | `ES256`, or `RS256` of at least 3072 bits | The client's assertions, which auth1 verifies | auth1 holds no private half | 2 years (NIST: 1 to 2), by the client's owner | The client publishes the new key before it signs with it |
| Database, broker, Redis, mail and SMS credentials: `database.dsn_file`, `amqp.url_file`, `redis.password_file`, `delivery.direct.smtp.password_file`, `delivery.direct.sms.token_file` | The other system's | Signing in to that system | Any other system; `auth1_migrator`'s DSN is never given to `serve` | By the platform, 1 year at most | By the platform, then a restart |

Certificates: auth1 holds none of its own, since the proxy or the mesh ends TLS. It verifies those of
PostgreSQL, the broker, Redis, the trace collector, the mail server, the SMS gateway and each `jwks_uri`, with TLS 1.2 or
later, against the system's authorities or the one the DSN names (a mesh may take this over where the
configuration says so). `service_auth.mesh.ca_file` is the authority of the callers' certificates, where auth1
checks those itself. Their life is the deployment's.

Hashes without a key are SHA-256, and only of values with 256 random bits: refresh tokens, flow handles and link
tokens. Passwords have Argon2id (TDD-03 §1). Randomness is the operating system's, through Go's `crypto/rand`.

### 1.3 Where the policy departs from NIST

- **The blind-index key has no planned end.** Two keys at once would let an address be verified twice, so a
  replacement needs every replica stopped (TDD-01 §3.2). The key reveals nothing by itself: with it and a copy of
  the database, somebody can test whether a known address has an account. It is replaced when it may be known.
- **The MAC key has no planned end.** A replacement takes everybody's recovery codes away, and a person without
  them can be locked out. One-time codes live minutes, a recovery code works once, and without a copy of the
  database the key tests nothing. It is replaced when it may be known.
- **An old pepper may verify for more than NIST's three further years.** Only its owner's sign-in moves a hash to
  the new pepper. Taking the old one away would lock out whoever comes back late.
- **The limit of 2³² values for a field key** is that of AES-GCM with random nonces (NIST SP 800-38D). Each
  refresh of a session seals a value, so the limit comes before two years only above some 68 refreshes a
  second, day and night. Such a deployment rotates sooner.

## 2. Data

### 2.1 Levels

| Level | What it is | Examples |
|---|---|---|
| **Secret** | Whoever has it can act as a person, a service or auth1, or open what is protected | Passwords, one-time and recovery codes, link tokens, handles, TOTP secrets, refresh and access tokens, keys, credentials |
| **Personal** | Says who a person is, or reaches them | Email addresses, phone numbers, display names |
| **Client detail** | Says where a person was, and with what | IP addresses, user agents |
| **Internal** | Means nothing outside the deployment, but may be tied to a person inside it | Ids of accounts, sessions, devices and flows; roles, status and its reason; locale; times; counts; keyed hashes |
| **Public** | Made to be read by anybody | The JWKS, the server metadata, key ids, client ids |

A token that is only encoded counts by what it lets its holder do and by what can be read in it: an access token
is Secret as a whole, and what is inside is Internal, since anybody who holds it can read it.

| Rule | Secret | Personal | Client detail | Internal | Public |
|---|---|---|---|---|---|
| On the network | TLS, or a mesh's encryption | The same | The same | The same | The same |
| In the database | Hashed when auth1 need only recognise it, else encrypted, and only while it is needed. Keys and credentials never | Encrypted; searched by a keyed hash. Never in a form that a guess can be tested against without a key | Plain, in `auth_audit` and `sessions` alone | Plain | Plain |
| On disk and in backups | Encrypted by the platform as well (A-7) | The same | The same | The same | — |
| Protection against change | The place is bound to the ciphertext | The same | The audit is append-only | The audit is append-only; events carry the account's version | Signed, or served over TLS |
| Kept | Until used, replaced or expired | While the account exists; then until its purge or its erasure on request | 90 days | §2.2 | — |
| In logs, traces and metrics | Never | Never, not even masked | Never by auth1. A proxy's log: §3.2 | Ids in logs; no account or session id in a metric or a trace | Yes |
| In events and delivery requests | Never: a reference in its place | Never: a reference in its place | Never | Yes | Yes |
| In answers | Once, to its owner; a code or link of a message being sent, by the resolver | Identifiers to their owner, masked, and to a service with `directory:read:identifiers`; display names to their owner and to a service with `directory:read`; both by the resolver, for a message being sent | The user agent, to its owner | To its owner and to services with the scope | To anybody |
| Who reads it in the database | `auth1_app`, and the operators who have its DSN | Nobody without the field key as well | `auth1_app`, and the operators who have its DSN | The same | — |

Privacy is kept mostly by not holding things: tokens, events and messages name an account by an id that means
nothing elsewhere, and answers do not tell whether an address has an account (I-20).

### 2.2 Where each is kept

The periods are defaults; the keys are in `retention` (TDD-01 §5).

| Table | Secret | Personal | Client detail | Kept |
|---|---|---|---|---|
| `accounts` | — | `accounts.display_name`, encrypted | — | While the account exists. Deleted while `pending`: 7 days. Otherwise until `auth1 accounts erase` |
| `identifiers` | — | `identifiers.value`, encrypted; `identifiers.value_bidx`, a keyed hash | — | As its account |
| `password_credentials` | The Argon2id hash of a peppered password | — | — | Until the password changes or the account closes |
| `totp_factors` | `totp_factors.secret`, encrypted | — | — | Until MFA is removed or the account closes |
| `recovery_codes` | `recovery_codes.code_mac`, a keyed hash | — | — | Until the next set, the end of MFA or the account's closing |
| `account_roles` | — | — | — | As its account |
| `flows` | `flows.handle_hash`, a hash; `flows.pending_secret`, encrypted, until the flow closes | — | — | 30 days after it closes |
| `challenges` | `challenges.secret_mac`, a hash; `challenges.secret`, encrypted, until the challenge closes | `challenges.target_value`, encrypted; `challenges.target_bidx`, a keyed hash | — | 30 days after it closes |
| `challenge_sends` | — | `challenge_sends.target_bidx`, a keyed hash | — | As its challenge |
| `sessions` | — | — | `user_agent`, until 90 days after the last use | 90 days after it ends |
| `refresh_tokens` | `refresh_tokens.token_hash` and `refresh_tokens.successor_hash`, hashes; `refresh_tokens.successor_enc`, encrypted, for the grace window | — | — | As its session |
| `sign_in_throttles` | — | — | — | 90 days after the last failure |
| `sms_budget` | — | — | — | 30 days |
| `client_assertions` | — | — | — | Until the assertion expires |
| `idempotency_keys` | — | `idempotency_keys.response`, encrypted; `idempotency_keys.request_hash`, **a hash without a key** (§2.3) | — | 24 hours |
| `signing_keys` | No key: its id, algorithm and times alone | — | — | Always |
| `auth_audit` | — | — | `ip` and `user_agent`, for 90 days | Always, until the deployment drops a month past its legal horizon |
| `outbox` | — | References alone | — | 7 days after it is sent; a parked row until an operator acts |

Outside the database:

| Where | What | Level | Kept |
|---|---|---|---|
| Redis | Client addresses (an IPv6 one by its /64), service client ids, and counts | Client detail | The window of the limit, by expiry |
| The broker | Events | Internal | By the consumers |
| The delivery service, or the mail server and the SMS gateway | A message with the address, and its code or link | Secret, Personal | By its owner, who must log neither |
| The file `bootstrap.emails_file` | The first administrators' addresses | Personal | Empty it once they have accepted |
| The file `passwords.deny_list_file` | Common passwords, nobody's in particular | Public | — |
| The browser | The refresh cookie, and the access token in the page's memory | Secret | The life of the session |
| The browser | The device cookie, which signs nobody in | Internal | The life of the cookie (TDD-07 §4) |
| Backups | All of the database | As above | By the platform. An erasure is repeated after a restore (TDD-08 §6.13) |

### 2.3 What holds the rules

| Rule | Evidence |
|---|---|
| Secrets and personal values are not stored plain | [`TestCreateStoresNoPlaintext`](../../internal/adapters/postgres/accounts_test.go), [`TestTOTPSecretNotPlaintext`](../../internal/adapters/postgres/accounts_totp_test.go), [`TestFlowsStoreNoPlaintext`](../../internal/adapters/postgres/flows_challenges_test.go), [`TestSessionsStoreNoPlaintext`](../../internal/adapters/postgres/sessions_rotate_test.go), [`TestIdempotencyResponseSealed`](../../internal/adapters/postgres/idempotency_test.go) |
| A ciphertext works in its place alone | [`TestOpenOtherPlace`](../../internal/adapters/crypto/field_test.go), T-35 |
| A secret goes when it is used or closed | [`TestClosedHoldsNoSecret`](../../internal/adapters/postgres/flows_attempts_test.go), [`TestI13EraseSuccessors`](../../internal/adapters/postgres/sessions_erase_test.go), [`TestApplyStatusDeleteErases`](../../internal/adapters/postgres/accounts_status_test.go) |
| Rows go on time | [`TestPurgeByAge`](../../internal/adapters/postgres/retention_test.go), [`TestPurgeFlows`](../../internal/adapters/postgres/retention_flows_test.go), [`TestPurgeSessions`](../../internal/adapters/postgres/retention_flows_test.go), [`TestPurgeExpiredAccounts`](../../internal/adapters/postgres/retention_accounts_test.go) |
| Client details go after 90 days | [`TestClearAuditDetails`](../../internal/adapters/postgres/retention_details_test.go), [`TestClearSessionUserAgents`](../../internal/adapters/postgres/retention_details_test.go) |
| The audit is append-only | [`TestAuditImmutable`](../../migrations/grants_test.go) |
| Nothing secret or personal in logs, events, messages or the audit | [`TestRedaction`](../../internal/telemetry/redact_test.go), T-9 |
| Personal values only to who may have them | [`TestDirectoryValuesNeedScope`](../../internal/app/directory_test.go), T-12 |

**One rule is not kept.** `idempotency_keys.request_hash` is a SHA-256, without a key, of a service's request.
The body of an invitation or of an email change by support holds an address. Somebody with a copy of the
database could therefore test guesses of it, for the 24 hours that the row lives; for an invitation they must
guess the rest of the body too. So requirement 14.2.4 stays **Not met**. A keyed hash would close it.

## 3. Logs

### 3.1 What auth1 writes

| Log | Events | Form | Where it is kept | For how long | Used for | Who reads it |
|---|---|---|---|---|---|---|
| The service's log | Each request by its route, status and duration; refusals of callers and tokens; failures, panics, retries, parked rows, job and key problems | JSON, a record a line, with a request and a trace id (TDD-08 §5.1) | Standard output; the deployment collects it into a store of its own | 90 days, and no more than a year | Finding faults, by the runbooks | The operators on call |
| The audit, `auth_audit` | Each sign-in and its refusals, every change of an account, its factors, sessions or roles, each service's write, directory read and resolved message, each operator command | Rows with the time, actor, account, action, outcome and details; no value of an identifier | PostgreSQL, a partition a month | Always; `ip` and `user_agent` for 90 days | Security investigations, and questions from a person about their account | The auth1 owner and whoever investigates, through `auth1_app`'s DSN or a role that may only read |
| Operator commands and migrations | What was done, with counts and ids | Text or JSON | The standard output and error of the job, as the service's log; the command itself is in the audit | As the service's log | Following a run | The operators |
| Traces | Spans of requests, transactions and calls, without values or account ids | OpenTelemetry, by OTLP | The collector named by `telemetry.otlp_endpoint`; nowhere when empty | 30 days at most | Slow or failed requests | The operators |
| Metrics | Counts and durations by client, caller, step and result | Prometheus | The deployment's Prometheus | By the deployment | Alerts and objectives | The operators |

### 3.2 What stands around it

These logs are the deployment's. What auth1 needs of them:

| Log | Rule |
|---|---|
| The proxy or mesh | No body, and no `Authorization`, `Cookie` or `Set-Cookie` header. Link tokens stay behind the `#` of an address and never reach it. It holds client addresses, so it is kept 90 days at most |
| PostgreSQL | By default it logs a statement that fails, and auth1's statements carry their values: client addresses, hashes and ciphertexts, and nothing plain that is Secret or Personal. So it is kept 90 days at most and read by the database's administrators alone, and `log_statement` and `log_min_duration_statement` stay off |
| Redis | Its slow log names keys, and so client addresses; it lives in memory alone |
| The broker | No message bodies |
| The delivery service, mail server and SMS gateway | No message text, which has the code or the link |

### 3.3 Access

The rules for whoever keeps the logs. auth1 itself holds only the part about its own role.

- Nobody changes a log: the store takes new records from the collector alone, and auth1's role can neither delete
  an audit row nor change more of it than clearing `ip` and `user_agent`.
- Reading is granted by name, to the people of the table above, and is itself recorded by the store.
- The logs and the audit name accounts by id. An id points to a person, so what is found there is not put in a
  public channel.
- The clocks of everything that logs are in step (A-4), and times are in UTC.

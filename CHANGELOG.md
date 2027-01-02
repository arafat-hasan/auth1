# Changelog

What changes between versions for whoever deploys auth1 or calls it. The commits have the rest.

## What a version number means

| Part | Raised when |
|---|---|
| First | Something that worked stops working: an operation or an event changes in a breaking way, a configuration that was accepted is refused or means something else, or an upgrade needs a step by hand |
| Second | Something is new. What worked goes on working |
| Third | Something is fixed, a vulnerable dependency included |

A security fix may have to refuse what was accepted in any version. Its entry says so first.

- **The contracts** (`api/openapi.yaml`, `api/asyncapi.yaml`) have versions of their own, which move apart from
  auth1's after 1.0.0 ([SDD](docs/design.md) §10). The paths keep `/v1` until a breaking change.
- **Event fields.** A new field in an event is no breaking change: a consumer must ignore the ones it does not know.
- **Error codes, and the `reasons` of a refused password.** A new one is no breaking change: a client that does not know
  a `code` must go by the HTTP status, and one that does not know a reason says that the password was refused. One that
  goes, or means something else, is.
- **Configuration.** Every new key has a default. A key goes, or gets another meaning, only when the first
  part is raised. auth1 refuses a key that it does not know, so take out the new keys before you go back
  to an older version. A changed default is in the entry.
- **The database.** Any version may bring migrations. Run `auth1 migrate up` with the new image before its
  first pod starts. The version before goes on working on the new schema, so to go back, deploy the older
  image and leave the schema as it is. A column goes only in a later version than the one that stopped using it:
  so raise the second part one step at a time, or stop every replica first
  ([TDD-01](docs/tdd/TDD-01-identity-and-data.md) §4.3).

## 1.0.0

The first release. It has nothing in common with the prototype that was in this repository before: no API, no
token and no data carries over.

**The hashing defaults are not measured on production hardware.** Passwords are hashed with Argon2id at 64 MiB and
2 iterations, above the minimum that OWASP recommends. How long that takes on your CPU, and how many replicas
carry your load, is open (SDD O-3): the only load tests so far ran on a laptop. There, the target of SDD §5 held on
2 replicas of 2 CPU, and did not hold once one of the two was lost. Before you go live, measure with
`test/load/README.md`, and plan for the loss of a replica.

### What it does

- **Accounts** with several identifiers (email, phone, …), each verified on its own and unique once verified.
  Registration, invitations, and resuming either.
- **Sign-in** with a password, or a code sent to an identifier where a client allows it. TOTP with recovery
  codes is optional for each account, and a client may require it.
- **Recovery and changes:** password reset by a link, with the second factor when the account has one; changes
  of email, phone and password that ask for the password again; notices to the account's addresses.
- **Sessions:** signed access tokens of at most 15 minutes, a JWKS with key rotation, and refresh tokens that
  rotate, so that a stolen one is found out when it is used again. A suspended or banned account gets a restricted session.
- **For services:** introspection, a directory, and control of statuses, roles, sessions, invitations and
  lost second factors, by workload identity or client credentials with scopes.
- **Events:** the life of an account as CloudEvents, at least once and in order for each account.
- **Operation:** metrics, traces, alerts with runbooks, rotation of every key, erasure of a deleted account, and
  example Kubernetes manifests.

### What it needs

- PostgreSQL 18, with two roles and point-in-time recovery.
- Redis, for the limits per IP alone: without it auth1 works and those limits do not.
- RabbitMQ or another AMQP 0-9-1 broker for the events. While it is down they wait in the database.
- A proxy in front that ends TLS, refuses plain HTTP and sets `Strict-Transport-Security`.
- A notification service, or an SMTP server and an SMS provider.
- For service callers, a mesh that gives workload identities, or client credentials.
- Secrets mounted as files: [the inventory](docs/security/inventories.md) has each key and how long it may live.
- A list of common passwords (`passwords.deny_list_file`). Without one auth1 starts, warns, and accepts them.

The published image is for `linux/amd64`. On another processor, such as a developer's arm64 laptop, `make image`
and `make compose-up` build one for it from source. The image is distroless and runs as a non-root user, on a
read-only root filesystem. [deploy/k8s](deploy/k8s/README.md) is where to start.

auth1 is under the Apache License 2.0 ([LICENSE](LICENSE)).

### What it does not do

- One deployment serves one product. There are no tenants.
- No OpenID Connect, no third-party clients, no social sign-in. Browser clients must be on the same site as
  auth1 (SDD O-4).
- No passkeys or other WebAuthn (O-5). TOTP can be phished.
- No defence against bots: there is a place to plug one in, and nothing in it (O-8).
- No limit on the sessions of an account (O-7), and no screens: neither for people nor for administrators.
- The requests to the notification service follow auth1's own proposal, since no such service has published a
  contract yet (O-1).

### Accepted risks

auth1 was reviewed by its own project against OWASP ASVS 5.0 Level 2: no independent audit and no penetration test
was made. These requirements are not met, and the owner accepts why
([docs/security](docs/security/README.md)):

- A TOTP code is taken 30 seconds early or late, and a reset link lives 30 minutes, longer than the standard allows.
- Recovery codes are stored as a keyed HMAC-SHA-256, not as a password hash.
- The refresh cookie has the prefix `__Secure-`, not `__Host-`.
- Suspending or banning an account leaves its sessions, restricted.
- Ending one's own sessions asks for no password.
- TOTP uses HMAC-SHA-1, which every authenticator app has.

An access token goes on working at other services for up to 15 minutes after its session has ended. A service that
cannot wait introspects it.

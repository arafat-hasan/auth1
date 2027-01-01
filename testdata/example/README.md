# Example secrets

Files named by `config.example.yaml`, so that `auth1 config check --config config.example.yaml`
passes from the repository root. Never put real secrets here.

`secrets/fields/` and `secrets/mac/mac.key` hold **public development keys**, generated for this
repository: the field keyring (`fields/keyring.yaml`: key 2 `active`, key 1 `decrypt`), the
blind-index key (`fields/bidx.key`) and the MAC key of OTPs, recovery codes and request hashes (`mac/mac.key`). Anyone
can read them, so they protect nothing: never use them anywhere else, and never copy them into a
deployment. `config check` and `serve` parse them as they would real keys.

`secrets/pepper/keyring.yaml` holds the password pepper keyring (WP-11): one key, id 1, `active`,
generated for this repository. It is a public development key, for the example and the tests
only; never use it anywhere else.

`secrets/signing/` holds the signing keyring (WP-12): an ES256 key, `active`, and an RS256
key, `next`, to show both, generated for this repository. They too are public development keys, for the
example and the tests only; never use them anywhere else.

`secrets/mac/device.key` holds the device-cookie MAC key (WP-52, TDD-07 §4), a public
development key generated for this repository; never use it anywhere else.

`templates/` holds the direct adapter's message templates (WP-45, TDD-06 §8.2): every default
message type in `en`, by each channel it can go by. They are plain examples to copy and restyle.

`secrets/bootstrap/emails.txt` names no address, so bootstrap is off. `config check` and `serve` read
it: with an address, they need a client that allows every role of `bootstrap.roles`, which the
example has not (TDD-02 §8.1).

The other files are empty placeholders: `config check` only checks that each exists and is
readable.

`secrets/db/` holds local development DSNs for the two roles of `deploy/postgres/roles.sql`, with
each role's name as its password. `dsn` is `auth1_app`'s, which `auth1 serve` reads through
`database.dsn_file`; `migrator-dsn` is `auth1_migrator`'s, which `auth1 migrate` takes with
`--dsn-file`. They reach a local PostgreSQL bootstrapped as CLAUDE.md shows. They have no TLS, so
they are accepted only with `AUTH1_APP_ENVIRONMENT=development`.

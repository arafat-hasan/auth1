---
paths:
  - "internal/adapters/{crypto,keyring}/**"
  - "internal/app/{fieldcrypto,blindindex,mac,place,password,signer,signingkeys,publickeys}*.go"
  - "internal/adapters/postgres/signingkeys*.go"
  - "cmd/auth1/keys*.go"
---

# Crypto, password hashing and signing keys

## Crypto (TDD-01 §3, TDD-08 §4)

- the ports are `app.FieldCrypto` (`Seal` / `Open` at an `app.Place`, built with `app.NewPlace` or, for
  `refresh_tokens`, `app.NewKeyPlace`), `app.BlindIndex` and `app.MAC`; callers tell failures apart with
  `errors.Is` on `app.ErrPlaceInvalid`, `app.ErrCiphertextInvalid`, `app.ErrUnknownKey` and
  `app.ErrBlindIndexType`.
- `internal/adapters/crypto` implements them, with `crypto.SHA256` for tokens and handles.
- Keyrings are `ParseKeyring(data, otherState)` (a `keys:` list of `{id, key, state}`, one `active`; the
  field keyring's other state is `decrypt`); `WatchedKeyring` holds the field keyring behind an atomic
  pointer and its `Run` re-reads the file every 30 s, keeping the last good one when the file is bad and
  setting `auth1_keyring_invalid{keyring}` at every poll (`WithInvalidGauge`).
- `Key` and `Keyring` redact themselves under `fmt` and `slog`; never take key bytes out of them for
  logging.
- `cmd/auth1/keys.go` loads the keyring and key files for `config check` and `serve`.
- The example's `fields/`, `mac/mac.key` and `pepper/` are public development keys
  (`testdata/example/README.md`).

## Passwords (TDD-03 §1)

- `internal/adapters/crypto/argon2id.Hasher` implements `app.PasswordHasher` (`Hash`, `Verify` with
  `needsRehash`, `VerifyDummy`; passwords are `[]byte`).
- The pepper keyring is a `crypto.WatchedKeyring` with other state `crypto.StateVerify`; `pepper_kid` is the
  key id as plain decimal text.
- All three methods share one semaphore of `passwords.argon2.max_concurrent` slots and return
  `app.ErrOverloaded` (503, `Retry-After: 1`) after `queue_timeout`.
- `New` computes the dummy hash, so it takes one hash's time; `serve` builds it at start-up.
- Never hash inside a transaction (G-4).

## Signing keys (TDD-04 §5)

- `internal/adapters/keyring.Keyring` loads `keys.keyring_file` (`Load` validates it; `config check` runs
  it), polls the file and its PEMs every 30 s, and syncs `signing_keys` through `app.SigningKeyStore`
  (`postgres.SigningKeys`; every time comparison is the database's `now()`).
- It implements `app.TokenSigner` (`Sign(payload, typ)`) and `app.PublicKeys` (`Key(kid)`, `Published()`);
  handlers and use cases take the ports, never the adapter.
- `handlers.API` (embeds `gen.Stub`) serves the JWKS and the server metadata.
- `serve` registers the `keyring` readiness check and runs `Keyring.Run` beside the servers.
- Private keys never print (`String`, `GoString`, `Format`, `LogValue`).
- The example keyring in `testdata/example/secrets/signing` holds public test keys; a fresh database makes
  its key wait `min_publish_before_use` (tests set `AUTH1_KEYS_MIN_PUBLISH_BEFORE_USE=0s`).

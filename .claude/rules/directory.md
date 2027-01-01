---
paths:
  - "internal/app/directory*.go"
  - "internal/adapters/postgres/directory*.go"
  - "internal/http/handlers/directory*.go"
  - "cmd/auth1/directory*.go"
---

# Directory

## Directory (TDD-05 §5, SDD D-14)

- `app.Directory` (`NewDirectory` refuses a missing store, registry, audit or logger; `newDirectory` in
  `cmd/auth1/directory.go`, mounted with `(*handlers.API).WithDirectory`) serves `batchGetAccounts`,
  `searchAccounts` and `listAccounts`.
- Handlers check the body against the contract (`422` naming the field) and copy `caller.From` into an
  `app.ServiceCaller` (`app` cannot import `caller`).
- Values are read only when the caller `Has(app.ScopeDirectoryIdentifiers)`: `DirectoryQuery.Values` false
  means the store neither selects nor opens `identifiers.value`; the use case then sets each record's
  `Identifiers` to nil (and with values, to a non-nil list), so the answer has an `identifiers` key exactly
  when values were read.
- Search normalises with the registry (`IDENTIFIER_NOT_ALLOWED`, for a type not configured or a value that
  does not normalise, answers `accounts: []`, store not called; any other error fails the call) and finds by
  blind index among verified, current identifiers.
- Deleted accounts appear only with `include_deleted`, whatever `statuses` says.
- List is keyset on `accounts.id` (`limit + 1` read); the cursor (`app.EncodeCursor` / `DecodeCursor`) is
  unpadded base64url of `{last_id, filter_hash}`, `ListFilter.Hash` a length-prefixed, domain-separated
  SHA-256 of the sorted filters (`limit` is not a filter), and only the exact string `EncodeCursor` gives
  for those filters is accepted (else `VALIDATION_FAILED` on `cursor`).
- `postgres.Directory` reads each call in one `SELECT`; it opens no transaction and takes no lock.
- Every call that reaches the use case writes one `auth_audit` row (`directory_batch_get`,
  `directory_search`, `directory_list`; actor `service`, the caller id, `on_behalf`; `details` counts and
  `values` only, or `{"code": …}` for a failure: `VALIDATION_FAILED` for a refused cursor or a limit below
  1, written before any read, `UNAVAILABLE` for a failed read), before the answer.
- An entry that cannot be written is logged (`audit write failed`); it fails a call that would have
  succeeded or been refused `503` with no records, while a failed read still answers its own error.
- Records print, log and marshal without display name or values.
- Tests: `internal/app/directory_test.go` (fake store), `internal/adapters/postgres/directory_test.go`
  (`directoryDB`, an `Open` counter), `cmd/auth1/directory_test.go` (`startDirServer` with mesh callers
  `dirFull`, `dirPlain`, `dirNone`; `directory(t, api, identity, op, body)`, `"Bearer <token>"` for a
  service token).

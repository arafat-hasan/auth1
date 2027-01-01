---
paths:
  - "internal/ops/**"
  - "internal/app/operator*.go"
  - "internal/adapters/postgres/operator_*.go"
  - "cmd/auth1/{operator,opaccounts,opcrypto,opkeys,opsessions,outbox}*.go"
---

# Operator commands

## Operator commands (TDD-08 §1, TDD-01 §3, §5.1, TDD-04 §2, §5.3)

- `internal/ops` over the ports in `internal/app/operator.go`, whose stores are
  `internal/adapters/postgres/operator_*.go`; a new command is wrapped in `operatorCmd`
  (`cmd/auth1/operator.go`: `--config`, `--actor`, and a `check` that runs before the configuration is read,
  where `--confirm` is judged) and audited through `ops.run`: `succeeded` in the change's transaction,
  `finished` for work done outside one, `failed` after it, both on a context that outlives an interruption,
  with a fixed text from `reason`, never the error's.
- `UnitOfWork.Do` matches `app.ErrCommitUnknown` when a COMMIT was sent and not answered (`outcome
  unknown`).
- `Keys.ForceActivate` only moves `first_published_at` back, for a key `active` or `next` in the file.
- `Sessions.RevokeAll` takes the sessions live at its start, 100 accounts a transaction, each with its event
  and audit row, and waits `SettleWait` for transactions begun before it (`ErrOpenTransaction`);
  `lockAccounts` locks accounts for a store without opening their names.
- `Fields.Reencrypt` reads without a lock, seals outside any transaction and replaces a value only if it is
  still the one read (`FOR NO KEY UPDATE SKIP LOCKED`), so it moves no version; it repeats until a pass
  finds nothing and is `ErrStillSealing` when that never comes.
- It takes the new key's id (`--key`) and refuses a keyring with another active (`ErrKeyNotActive`).
- Its pages must come from the primary key (`TestReencryptPlans`).
- **A new encrypted column goes in `sealedColumns`, a new blind index in `OperatorIndexes.Rebuild`**
  (`TestEveryEncryptedColumnCovered`, `TestEveryBlindIndexCovered`), and a new place for personal data in
  `OperatorAccounts.Erase`.
- `Indexes.Rebuild` is one transaction, refused while another connection of the service's role exists.
- `Accounts.Erase` takes `deleted` accounts only and keeps a registration or invitation flow, which the
  purge finds the account by.
- Tests: `internal/ops/*_test.go` (`newOpsEnv`, real repositories; `withKeys` is a replica under other keys;
  `newRebuild` closes the service's pool) and `cmd/auth1/operator_test.go`.

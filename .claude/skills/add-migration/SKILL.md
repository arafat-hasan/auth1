---
name: add-migration
description: Adds a PostgreSQL migration to auth1, with the grants, indexes, retention, erasure and inventory entries a schema change also needs. Use when creating or changing a table, column, index or constraint.
---

# Add a migration

Background: `migrations/README.md` and `.claude/rules/postgres.md`.

1. **Design first.** The schema is TDD-01 §4. Correct it there in the same pull request, or first if a decision changes.
2. **Create the pair:** `make build && ./bin/auth1 migrate create <name>` (lower-case letters, digits and `_`). Never
   edit a migration that is on `master`.
3. **Write the `up` file.** Open with a comment saying why, with the TDD section. It runs in one transaction, so no
   `CREATE INDEX CONCURRENTLY`.
4. **Write the `down` file.** It starts `-- Reverts NNNNNN.` and undoes exactly the `up`.
5. **Do what the change also needs:**

   | The migration adds | Also | Checked by |
   |---|---|---|
   | A table | An explicit grant of each privilege `auth1_app` needs, and no more | `TestAppGrants` |
   | A foreign key | An index on it | `TestForeignKeysIndexed` |
   | A table that references `accounts`, `flows`, `challenges` or `sessions` | Its deletion in `internal/adapters/postgres/retention.go` and a row in the test's `fill`. For a child of `challenges` or `sessions`, the `deleteDueWith` statements too: **no test finds those** | `TestPurgeExpiredAccounts`, in part |
   | A retention statement | An entry in `retentionStatements`, and an index on the cut-off column | `TestRetentionPlans` |
   | An encrypted column | `sealedColumns` | `TestEveryEncryptedColumnCovered` |
   | A blind index | `OperatorIndexes.Rebuild` | `TestEveryBlindIndexCovered` |
   | A place for personal data | `OperatorAccounts.Erase`: **no test finds it** | You |
   | A table or a `bytea` column | Its row in `docs/security/inventories.md` | `TestInventories` |

6. **Test the constraints** the migration adds in `migrations/`, each with a row that it must refuse.
7. **Run**, with Docker, so that nothing skips:

   ```bash
   AUTH1_REQUIRE_DOCKER=1 go test -race ./migrations ./internal/adapters/postgres/... ./internal/ops ./test/security
   ```

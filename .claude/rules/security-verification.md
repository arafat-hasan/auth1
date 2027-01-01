---
paths:
  - "test/{zap,security}/**"
  - "docs/security/**"
---

# ZAP scan and security documents

## Security (TDD-08 §9)

- `test/zap` seeds a stack of its own (`seed`: an account for each path, the contract with live examples,
  ZAP's plan) and judges the scan (`check`).
- A new operation needs its example in `seed.go` (`make zap` names one without), and an alert that is wrong
  a reason in `rules.yaml`, for its operations alone; one whose first success uses up its credential goes
  under `once` there.
- A request counts as an attack only past the limits and the credential checks (`reached`), and not if the
  seeding sent it.
- `docs/security` is the ASVS 5.0 checklist and the threat review; `test/security` checks that each
  requirement is there once and that every file, test and case named exists, so renaming one of those means
  correcting the row, and a new threat in SDD §12 needs its row.
- A fixed finding changes its rows, the counts and the index.
- `inventories.md` has the keys with their periods, the protection levels of the data and the logs: a new
  table, `bytea` column or `_file` configuration key goes there, or `TestInventories` fails.

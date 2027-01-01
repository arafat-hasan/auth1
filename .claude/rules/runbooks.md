---
paths:
  - "docs/runbooks/**"
  - "test/deploy/runbooks_test.go"
---

# Runbooks

## Runbooks (TDD-08 §6)

- `docs/runbooks`, one file for each entry of §6, with the same six sections, and `README.md` with the
  alerts and the shared commands.
- `test/deploy/runbooks_test.go` checks them, so a renamed command, flag, metric, log message, configuration
  key or column fails there: correct the runbook too.
- In a runbook, quote a log message as `"msg":"…"`, search the logs with `grep -E '…'`, whose alternatives
  are checked too, and give SQL as one read-only statement whose first line is `-- role: auth1_app`; the
  test runs it.
- An `auth1` command in a code block is run up to the reading of its configuration, so a new placeholder
  goes in `placeholders`.
- `TestOperatorJob` runs the index's shell function against a stub of `kubectl`, and `make check-alerts`
  parses the PromQL.

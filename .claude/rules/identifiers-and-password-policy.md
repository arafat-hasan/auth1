---
paths:
  - "internal/domain/{identifier,password}/**"
  - "cmd/auth1/config*.go"
---

# Identifiers and password policy

## Identifiers (TDD-01 §2)

- `internal/domain/identifier` holds the `Type` interface (`Normalise`, `VerifyMethods`, `CanSignIn`,
  `Variants`, `CheckPolicy`), the built-in `Email` and `Phone` (`identifier.Builtin()`) and the `Registry`.
- `NewRegistry` checks the `identifiers` policy against the types and returns `PolicyErrors`;
  `loadIdentifiers` in `cmd/auth1` runs it after `Validate` for `config check` and `serve`.
- Refusals are `IDENTIFIER_NOT_ALLOWED` and never carry the value.
- An empty `calling_codes` allows no phone.
- `TestSimpleFoldUnicodeVersion` fails when Go's Unicode version changes: re-check `simpleFold` against
  CaseFolding.txt.
- Both normalisers are fuzzed (`FuzzEmail`, `FuzzPhone`: deterministic and idempotent).

## Password policy (TDD-03 §2)

- `internal/domain/password.Check(password []byte, variants, Policy) []Reason` returns every reason that
  applies, in the order of `Reasons()` (checked against the contract's `Problem.reasons` in
  `test/contract`); `Rejected(reasons)` is the `PASSWORD_REJECTED` error.
- The caller passes the account's identifier variants (`Registry.Variants`).
- Lengths are code points of the NFKC form; the password, variants and deny-list entries are compared as
  `NFKC(fold(NFKC(s)))` with full case folding, and variants under 4 code points are ignored.
- `ParseDenyList(io.Reader)` is pure; `loadPasswordPolicy` in `cmd/auth1` opens `passwords.deny_list_file`
  for `config check` and `serve`, so a bad file fails start-up; `warnDenyList` warns of one with under 3000
  entries that the lengths allow.

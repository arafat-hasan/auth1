---
paths:
  - "internal/app/recovery*.go"
  - "internal/adapters/postgres/accounts_recovery*.go"
  - "internal/http/handlers/recovery*.go"
  - "cmd/auth1/recovery*.go"
---

# Password reset

## Recovery (TDD-02 §6, SDD D-10)

- `app.Recovery` (`NewRecovery` refuses a missing dependency, a `Via` that is not a registry type of the
  email channel, a `FlowTTL` or `AccountLimit` not above 0 and a `Challenges` whose `LinkTTL` is not
  `FlowTTL`; `newRecovery` in `cmd/auth1/recovery.go`, mounted with `(*handlers.API).WithRecovery`, nil:
  `501`) has `Request`, `Start` and `Complete`.
- `loadRecovery` (for `config check` and `serve`) refuses a `recovery.via` that is not a configured
  email-channel type, and with no email-channel type at all turns the reset off (a warning; its operations
  answer `501`).
- `Clients` holds only clients with a `link_base_url`.
- Its `Challenges` has `LinkTTL` = `links.reset_ttl` (the flow's lifetime too): `OpenResetLink`
  (`reset_link`, `auth.password_reset_link`) and `OpenResetStepUp` (`reset_step_up`,
  `auth.password_reset_code`).
- `Request` answers nil (202) whatever the account state: after the client check, L-5, L-8 and bot defence
  (`RATE_LIMITED`), a value that does not normalise answers at once, and one with no verified identifier
  takes the address lock (`SendBatch` with no challenges) unaudited; under the account lock, a status that
  may not reset, an identifier no longer current and verified, L-6 (`Flows.CountOpened`) or a send refused
  by L-7/L-9 rolls back after taking the address lock, sends nothing and is audited `password_reset.request`
  with `skipped` (`status`, `identifier`, `account_limit`, `send_limit`).
- `Start` (L-12) decides the proof under the account lock (`decide`): `totp` for a confirmed TOTP factor,
  else `sms` with `recovery.sms_step_up` and a verified phone (sends the code unless one is open; L-8;
  `identifier.MaskPhone`), else `none`, and stores `PasswordResetState{Started, Proof}`; it is repeatable.
- `Complete` checks L-12, the token's flow (`flowId`, started), the proof fields (`VALIDATION_FAILED`,
  uncounted), L-11, the policy and the hash before any transaction (G-4); an SMS code is checked in a
  transaction of its own (`verifySMS`: a wrong try commits, I-4, then `SecondFactor.Fail`; a try that goes
  past L-11 answers `RATE_LIMITED`; a step-up consumed already passes); the change transaction locks the
  account, `Throttles.ResetAll`, the flow and challenges, decides the proof again (a different one is
  `CHALLENGE_CLOSED`), verifies TOTP or a recovery code through `SecondFactor.Verify` (a wrong one rolls it
  all back, then `Fail`), consumes the link, completes the flow, `SetPassword`, `RevokeAll(password_reset)`,
  the `notice_password_changed` notice (`how: reset`; a `NoticeSkip` goes into the audit as
  `notice_skipped`), `account.password_reset` (`app.PasswordReset`, `second_factor` an `app.ResetFactor`
  from `resetFactor`) and the audit; status and TOTP factor are untouched.
- Every miss is the same `CHALLENGE_CLOSED`.
- Tests: `internal/app/recovery_*_pg_test.go` (`newRecoveryEnv` over `newMFAEnv`, `withStepUp`,
  `recoveryHasher`) and `cmd/auth1/recovery_test.go` (T-5, T-38, L-6).

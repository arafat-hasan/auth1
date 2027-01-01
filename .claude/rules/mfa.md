---
paths:
  - "internal/domain/mfa/**"
  - "internal/app/{secondfactor,signin_mfa,mytotp,totpkit}*.go"
  - "internal/adapters/postgres/accounts_totp*.go"
  - "cmd/auth1/signin_mfa*.go"
---

# Second factor and self-service MFA

## Second factor (TDD-03 §3, TDD-07 §3)

- `internal/domain/mfa` is RFC 6238 (`Step`, `Code`, `Match`: exactly six ASCII digits, every step within
  the skew compared in constant time, the highest match returned; `FuzzMatch`) and `NormaliseRecoveryCode`.
- `app.SecondFactor` (`NewSecondFactor`; `newSecondFactor` in `cmd/auth1/signin.go` from `mfa.*` and
  `rate_limits.factor_failures`; also for WP-54/60/61) has `Limited` (L-11, checked on an unlocked read and
  again under the lock), `Verify` (in the caller's transaction under the account lock: `AcceptTOTPStep`,
  I-19, or `UseRecoveryCode`, I-18; then `NotifyUsed`: `abuse-protection.md`, SMS budget), `Fail` and
  `Answer` (past L-11, `Retry-After` is the rest of the window `Fail` reports in `Since`).
- A wrong code rolls the verifying transaction back; `Fail` then counts `Accounts.FailFactor` (a
  transaction, no account lock, no `version` move) and `Flows.FailAttempt` (one conditional statement; at
  `mfa.attempts_per_flow` it cancels the flow `attempts`, erasing secrets; L-10).
- `SignIn.SecondFactor` serves `POST /v1/sessions/mfa` (`completeSignIn`, which declares `User-Agent`);
  under the locks it re-checks L-11 and `decide`s the sign-in before any code is verified, so such a refusal
  is audited and nothing is used or counted.
- The handler refuses a `second_factor` outside the `oneOf` with `422` itself.
- Tests: `internal/app/secondfactor_env_pg_test.go` (`newMFAEnv`: real repositories, a fake clock,
  `lockCounter`), `internal/app/signin_mfa_replicas_pg_test.go` (`replica` for R-3) and
  `cmd/auth1/signin_mfa_test.go` (`totpCode`, `recoveryCodes`, `mfaHandle`, `complete`).

## Self-service MFA (TDD-03 §4.2, §5.4, SDD I-16)

- `app.MyTOTP` also has `Enable`, `ConfirmEnable` and `Remove` (`POST` and `DELETE /v1/me/totp`, `POST
  /v1/me/totp/confirm`).
- `Enable` refuses a confirmed factor (`MFA_STATE_INVALID`) before the password is verified, else stores the
  secret with `Accounts.StartTOTP`, the same unconfirmed row a forced enrolment uses, so the later start
  wins.
- There is no flow: `ConfirmEnable` takes any live session of the account, `CHALLENGE_CLOSED` when no secret
  was started or it is older than `mfa.replacement_flow_ttl` (`TOTPFactor.Age`, by the database's clock),
  and a wrong code counts in `factor_failures` alone, without `attempts_left`.
- `totpKit.confirm` is the one confirmation of a new factor (step, recovery codes, notice,
  `account.mfa_enrolled` with its `via`), for `Enrolment` too.
- Enabling revokes no session and leaves every `amr` as it was.
- `Remove` answers success and writes nothing, not even an audit, when TOTP is off, before the password or
  by the time of the lock (but a removal from another session revoked this one: `TOKEN_INVALID`); an
  unconfirmed secret is off and stays.
- Otherwise, with `eraseMFA`, it erases the factor and every recovery code and cancels the open `sign_in`
  and `totp_replacement` flows (`mfa_removed`), then revokes the other sessions (`mfa_removed`), sends
  `notice_mfa_changed` (`change: removed`) and emits `account.mfa_removed` (`app.MFARemoved`), never
  `account.sessions_revoked`.
- `eraseMFA` runs before a session is locked (G-5).
- Tests: `internal/app/mytotp_enable_pg_test.go`, `mytotp_remove_pg_test.go` and `TestT37SelfServiceMFA` in
  `cmd/auth1/credentials_test.go`.

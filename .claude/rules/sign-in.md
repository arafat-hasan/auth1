---
paths:
  - "internal/app/{signin,throttles,device}*.go"
  - "internal/domain/account/**"
  - "internal/adapters/postgres/throttles*.go"
  - "internal/http/handlers/signin*.go"
  - "cmd/auth1/signin*.go"
---

# Sign-in by password and by OTP

## Sign-in (TDD-02 §5.1, §5.3, TDD-07 §4)

- `app.SignIn` (`NewSignIn` refuses a missing dependency or a lifetime not above 0; `cmd/auth1/signin.go`
  builds it) has `Password` (`POST /v1/sessions`) and `Complete`.
- `Password` checks the client, the type and L-2, then, outside any transaction, finds the verified
  identifier (a miss or a value that does not normalise is `VerifyDummy` and `INVALID_CREDENTIALS`), picks
  the bucket, refuses a delayed one (`SIGN_IN_DELAYED`), verifies, decides SDD §8.1 and the roles, and
  rehashes.
- A wrong password is `SignInThrottles.Fail` in a transaction that locks no account, then its audit.
- The success transaction locks the account and decides again on the identifier, the password's `changed_at`
  (a concurrent rehash keeps it), the status, the roles and the TOTP read under the lock; it resets the
  bucket, writes `Accounts.RehashPassword` (compare-and-swap, keeps `changed_at`), then opens a `sign_in`
  flow (`MFA_REQUIRED`, `MFA_ENROLMENT_REQUIRED`: an `app.StepCode`, not a `domain.Code`) or calls
  `Complete` with no flow.
- `Complete` (for WP-53 and WP-54, inside their transaction under the account and flow locks) refuses a flow
  that is not the account's `sign_in` on the client (`app.ErrCompletionMismatch`) and a session without
  `mfa` where I-16 needs one (`app.ErrMFANotPassed`), completes the flow, ends the session of the request's
  refresh cookie (`Completion.RefreshCookie`, `replaced`; the same account's and client's only, by the final
  request alone), creates the session and its refresh token, issues the token through `app.AccessIssuer`
  (`tokens.Issuer.Issue`; `app` cannot import `tokens`), audits `sign_in` and sends the new-sign-in notice.
- `app.SignInThrottles` (`postgres.SignInThrottles`, `sign_in_throttles`): `Delay` and `KnownDevice` lock
  nothing, `Fail` needs a transaction but no account lock, `Reset` / `ResetAll` the account lock; the delay
  rule is `account.ThrottlePolicy.Delay`, the buckets `account.UntrustedBucket` and `account.DeviceBucket`.
- The device cookie is `app.DeviceCookies` over `app.DeviceMAC` (`crypto.DeviceMAC`, keyed by
  `encryption.device_cookie_key_file`, `keys.device`); native clients get none and use `untrusted`.
- `signIn` takes the cookie and `User-Agent` as declared parameters; the handler writes both `Set-Cookie`s
  itself (`signInTokens`).
- API tests in `cmd/auth1/signin_test.go` use `startSignInServer` (the `secure` client with `mfa: required`,
  a Redis of its own, the notice on) and `account`, which activates a registered account and grants `user`
  in SQL until WP-54.

## OTP sign-in (TDD-02 §5.2, SDD D-17)

- `app.SignIn` also has `RequestOTP` (`POST /v1/sessions/otp`) and `VerifyOTP` (`/otp/verify`), in
  `internal/app/signin_otp.go`, for clients whose `SignInClient.OTP` (the `otp_channel`, set only when `otp`
  is in `first_factors`) is the identifier type's `Channel()`; others are `VALIDATION_FAILED` before any
  lookup.
- After L-2, L-8, bot defence (all `429`) and, by SMS, the budget (`503`) `RequestOTP` always answers a
  handle and now + `otp.ttl`: what sends nothing (no such identifier, status, roles, L-7 or L-9) takes the
  address lock all the same (`SendBatch` with none; a value that does not normalise takes no lock), writes
  nothing but its audit (`sign_in.otp_request`, `skipped`; one that cannot be written fails the request, as
  it does a hit) and gives a handle that matches nothing.
- A new request ends no sign-in in progress.
- A hit opens a `sign_in` flow at `StepFirstFactor` and `Challenges.OpenSignIn` in one transaction.
- `VerifyOTP` answers one `CODE_INVALID` without `attempts_left` for whatever does not sign in, a foreign
  `Origin` and a handle of another step included (never add a second answer there); the audit
  (`sign_in.otp`) keeps the account and flow, and why in `failed` (`handle`, `client`, `step`, `origin`,
  `code`, `closed`, `identifier`, `account`).
- Its tries count per challenge alone, never in L-10 or L-11 (anyone can ask for a code), and the password
  throttle is neither read nor reset.
- A right code passes the locked flow to `AfterFirstFactor` (`FirstFactorPassed.Flow`), which completes that
  flow or moves it to `second_factor` or `enrolment` under a **new** handle with its `expires_at` kept; a
  refusal there (`ACCOUNT_RESTRICTED`, `ROLE_NOT_PERMITTED`) rolls back, so the code stays usable.
- `loadSignInCodes` in `cmd/auth1/signin.go` (for `config check` and `serve`) refuses an `otp` client whose
  channel no sign-in type has, `config.Validate` an `otp.ttl` above `mfa.sign_in_flow_ttl`.
- Tests: `internal/app/signin_otp_*_pg_test.go` (`newOTPEnv` over `newIdentifierEnv`: `ask`, `sent`,
  `verify`, `passes`), `signin_flow_pg_test.go` and `cmd/auth1/signin_otp_test.go` (T-4; `startOTPServer`,
  `withPhone`, `otpCode`, `shape` for answers that must be alike).

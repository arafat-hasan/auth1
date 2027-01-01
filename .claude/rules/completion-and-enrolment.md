---
paths:
  - "internal/app/{registration,enrolment,signin,signin_complete,totpkit}.go"
  - "internal/app/{registration_complete,enrolment}*_test.go"
  - "internal/http/handlers/{registration,enrolment}*.go"
  - "cmd/auth1/enrolment*.go"
---

# Registration completion and forced enrolment

## Completion and forced enrolment (TDD-02 §3, TDD-03 §3.4, §4.1)

- `SignIn.AfterFirstFactor` (`FirstFactorPassed`, in the caller's transaction under its account lock) is the
  one second-step decision: it first `decide`s (a refusal is its `answer` return, apart from `err`), then a
  `sign_in` flow at `second_factor` or `enrolment`, or `Complete`; `Password` uses it.
- In these use cases a refusal under the locks sets `answer` and returns `errRefused` (rolled back, no
  version move); nothing recovers an answer from `Do`'s error, whose `UNAVAILABLE` is a failure and never
  audited.
- `Registration.Complete` (`POST /v1/registrations/{flowId}/complete`) locks account, flow and challenges,
  refuses a non-pending account (`CHALLENGE_CLOSED`) or pending types (`VERIFICATION_INCOMPLETE`) by rolling
  back, activates, grants the client's `DefaultRoles`, completes the flow, emits `account.registered`
  (`app.Registered`), audits `registration.complete` and calls `AfterFirstFactor` through
  `RegistrationDeps.SignIn` (`SignInStepper`; tests that do not complete pass `noSignIn{}`).
- `config.Validate` refuses a `self_registration` client without `default_roles`.
- `app.Enrolment` (`NewEnrolment`; `newEnrolment` in `cmd/auth1/enrolment.go`, mounted with
  `(*handlers.API).WithEnrolment`) has `Start` (a `sign_in` flow at `enrolment`, re-checked under the flow
  lock; `mfa.NewSecret` drawn before the transaction; `Accounts.StartTOTP` seals it; the URI from `mfa.URI`
  with `mfa.totp.label`: the verified email, the display name or none) and `Confirm` (L-12, L-11, recovery
  codes drawn and MACed before the transaction; under the account and flow locks: L-11, `decide`,
  `mfa.Match` on the unconfirmed secret (none is `CHALLENGE_CLOSED`, not counted), `ConfirmTOTP` at the step
  (I-19), `ReplaceRecoveryCodes`, the `notice_mfa_changed` notice (`change: enrolled`),
  `account.mfa_enrolled` (`app.MFAEnrolled`, `via: sign_in`), audit `mfa.enrol`, then `SignIn.Complete` with
  `amr` the flow's first factor, `otp`, `mfa` and the locked flow's state).
- A wrong code rolls back and counts through `SecondFactor.Fail`; no session exists before a confirmed
  factor (I-16).
- `TOTPSetup`, `Enrolled` and the commands print without secrets.
- `completeRegistration` and `confirmEnrolment` declare no `User-Agent`, so those sessions have none
  (`CompleteRegistration` has no such field).
- Tests: `internal/app/registration_complete_pg_test.go` (`newCompleteEnv`), `enrolment_pg_test.go` and
  `enrolment_confirm_pg_test.go` (`newEnrolEnv`), `cmd/auth1/enrolment_test.go` (`registerOn`, `enrol`,
  `codeFor`); `signInServer.account` completes the registration on `web` through the API, so each account
  starts with one session.

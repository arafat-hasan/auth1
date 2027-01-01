---
paths:
  - "internal/app/{reauth,passwordchange,passwordflows,mytotp,totpkit,identifierchange,emailchange,phonechange}*.go"
  - "internal/http/handlers/{credentials,identifierchange}*.go"
  - "cmd/auth1/{credentials,identifierchange}*.go"
---

# Reauthentication, password, TOTP, email and phone changes

## Reauthentication, password and TOTP changes (TDD-03 §1.5, §5)

- `app.Reauthentication` (`NewReauthentication`; `newReauthentication` in `cmd/auth1/credentials.go`, over
  `newCredentialPorts`) is the one check of every sensitive operation, for WP-62 and WP-63 too; never verify
  a password or a second factor for one by hand.
- An operation calls `Password(ctx, ReauthRequest{Current, Proof, Meta, Action, Require, Shadow})` outside
  any transaction, does its slow work (a hash, a secret), then `Do(ctx, passed, op)`, whose `op(ctx, in)`
  makes the writes under the account lock; `Do` then writes the success audit, to whose `in.Details`
  (`bucket`, `second_factor`) `op` may add; it opens no transaction of its own.
- Call both outside any transaction.
- `op` returns `(answer, err)`: either rolls everything back, so the code sent was not accepted and stays
  usable, and only `answer` is audited, by `Do`, so a refusal from a port is returned as `answer`.
- `op` may lock flows and challenges: `Do` re-reads the caller's session without a lock (G-5).
- `Password` checks the Origin, L-2 (and L-12 with a `second_factor`), the status (`fullAccess`), the
  session, `Require(hasTOTP)` (for `MFA_STATE_INVALID`; an operation that must check its state after
  reauthenticating leaves it nil and answers from `op`), L-11 for an account with TOTP, the throttle's
  delay, then the password; `Do` repeats the status, session, `Require` and L-11, refuses a `changed_at`
  that moved, runs `SecondFactor.Verify` and resets the bucket.
- The bucket is the session's device (`IntrospectedSession.DeviceID`), else `untrusted`.
- Every failed part, a missing factor included (it counts in `factor_failures`), is the same
  `REAUTHENTICATION_REQUIRED`; the audit's `failed` says which (`password`, `second_factor`,
  `second_factor_missing`, `password_changed`).
- `Shadow` is the slow work a success does next, run on a failed one so that both take as long.
- `app.PasswordChange` (`(*handlers.API).WithPasswordChange`) answers `PASSWORD_REJECTED` only from `op`,
  cancels the open `sign_in`, `email_change` and `phone_change` flows (`cancelPasswordFlows`,
  `password_changed`: the old password may have begun them; the password reset does the same), revokes every
  other session (`password_changed`), sends `notice_password_changed` (`how: changed`) and emits
  `account.password_changed` (`app.PasswordChanged`).
- `app.MyTOTP` (`WithMyTOTP`) has `StartReplacement` (a `totp_replacement` flow with `pending_secret`, for
  `mfa.replacement_flow_ttl`), `ConfirmReplacement` (any live session of the account with the handle; the
  code against the pending secret, `ReplaceTOTP` at its step, so a step the old factor used is a wrong code;
  L-10, L-11; recovery codes kept) and `RegenerateRecoveryCodes`; these three emit no event.
- `totpKit` (`internal/app/totpkit.go`) makes the URI, label and recovery codes for these and for
  `Enrolment`; `refuse` audits a refusal for any use case.
- A step for a bearer caller that finishes a flow starts its transaction with `Reauthentication.lockCaller`
  (account lock, `fullAccess`, live session).
- `countWrongPassword`, `SecondFactor.Fail` and `refuse` write on `outlive(ctx)`, so a disconnect after the
  verdict leaves no guess uncounted, and a wrong password is counted before, not with, its audit.
- Tests: `internal/app/reauth_env_pg_test.go` (`newReauthEnv`, `browser`, `proof`, `countingHasher`),
  `reauth_pg_test.go`, `passwordchange_pg_test.go`, `mytotp_pg_test.go`,
  `internal/http/handlers/credentials_test.go` and `cmd/auth1/credentials_test.go` (T-32; `signInServer.me`,
  `proofJSON`).

## Email and phone changes (TDD-02 §7, SDD D-11)

- `app.IdentifierChange` (`NewIdentifierChange` refuses a missing dependency; `newIdentifierChange` in
  `cmd/auth1/identifierchange.go`, mounted with `(*handlers.API).WithIdentifierChange`, nil: `501`) has
  `StartEmail`, `StartPhone`, `VerifyPhone`, `ResendPhone` and `ConfirmEmailLink`.
- Both starts go through `Reauthentication`; what they check before the password (`newValue`: Origin, the
  policy, L-8 once per message) must not tell whether it was right, so `available` (`IDENTIFIER_TAKEN`; the
  account's own value is `VALIDATION_FAILED` on `new_email` / `new_phone`) runs only in `op`.
- A session of a client without a `link_base_url` cannot start an email change (`422`).
- `finish` is the one way to apply a change, for support's changes too: under the account and flow locks it
  calls `apply` and completes the flow.
- `apply` takes the event's actor, asks nothing about who confirmed, retires the old identifier and adds the
  new one under a savepoint, cancels the account's open `sign_in` flows (`identifier_changed`: one may have
  passed a code sent to the old address), emits `account.identifier_changed` (`app.IdentifierChanged`, ids
  only; `previous_identifier_id` absent when one was added) and sends `notice_identifier_changed`: an email
  change's to the old address, already retired (`Notice.To`), a phone change's to the account's email, or
  the old phone in a deployment with no email type (a change by support tells every address:
  `service-writes.md`, Support operations).
- `IDENTIFIER_TAKEN` rolls back the savepoint alone, and the caller commits: the proof is used, the flow is
  cancelled `identifier_taken`, the old identifier stays.
- Email: `POST /v1/verification-links/confirm` stays `Registration.ConfirmLink`, which counts L-12, finds
  the link, checks the Origin and hands an `email_change` flow to `RegistrationDeps.EmailChange`
  (`EmailChangeConfirmer`; tests that confirm none pass `noEmailChange{}`).
- `EmailChangeState.Met()` says whether every address that must confirm has.
- A link has no session, so only an `active` account's applies, and under `required` the address asked must
  still be the account's; otherwise `CHALLENGE_CLOSED`, nothing written.
- The flow lives `links.verification_ttl`, its handle is given to nobody.
- Phone: the flow lives `flows.phone_change_ttl`; verify and resend take any live full session of the flow's
  account (another account's flow is `CHALLENGE_CLOSED` and counts nothing) through
  `Reauthentication.lockCaller`.
- An OTP whose wrong tries count in L-11 is tried with `tryOTP` in the transaction, which commits a wrong
  try, then `SecondFactor.wrongOTP` after it (`internal/app/otptry.go`, shared with the reset's step-up; the
  sign-in code uses `tryOTP` alone).
- `Challenges.OpenEmailChangeOld` / `OpenEmailChangeNew` / `OpenPhoneChange` open the challenges and
  `SendAll` sends to several addresses all or none, taking the address locks by type, then value (two
  crossed changes must not deadlock).
- `cancelPasswordFlows` is what a password change or reset cancels: open `sign_in`, `email_change` and
  `phone_change` flows.
- Tests: `internal/app/identifierchange_env_pg_test.go` (`newIdentifierEnv` over `newReauthEnv`,
  `withNotify`, `withTypes`, `secret`, `link`, `applied`, `changedNotices`, `leaksNothing`),
  `emailchange_*_pg_test.go`, `phonechange_pg_test.go`, `internal/http/handlers/identifierchange_test.go`
  and `cmd/auth1/identifierchange_test.go` (T-6; start an email change on `web`: `native` has no links).

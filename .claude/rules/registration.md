---
paths:
  - "internal/app/{registration,resume,challenges,refusal}*.go"
  - "internal/http/handlers/{registration,resume}*.go"
  - "internal/adapters/postgres/flows_resume*.go"
  - "cmd/auth1/{registration,resume}*.go"
---

# Registration and resume

## Registration (TDD-02 §2.4, §3)

- `app.Challenges` (`NewChallenges` refuses unusable `ChallengeRules`) opens a `verify_identifier` challenge
  (`OpenVerification`: an OTP stored as `MAC.OTP`, or a link token stored as its SHA-256) and sends it
  (`Send`: `SendCounts` takes the address lock, then the L-9 cooldown through `ExhaustedSince` and L-7,
  `RecordSend`, then `Messages`; a refusal is `RESEND_TOO_SOON` or `RATE_LIMITED` and writes nothing).
- Its `ResendRules` are the per-challenge resend rules.
- `app.Registration` (`NewRegistration` refuses a missing dependency) has one method per step (`Start`,
  `VerifyCode`, `Resend`, `ConfirmLink`), each one `UnitOfWork.Do` after its per-IP limits (L-4, L-8, L-12)
  and, for `Start`, after hashing.
- A step whose writes must stand although it answers an error (a wrong or last code, `IDENTIFIER_TAKEN`
  after consuming) commits and returns the answer after `Do`; a refused resend rolls back.
- At `Start` a send refused by L-7 or L-9 is skipped: the challenge stays open, unsent, for a resend, and
  the success audit lists `unsent_types`.
- Refusals are audited outside the transaction with their code (and the flow id and kind once the flow is
  found), never a value; an audit entry that cannot be written is logged; per-IP refusals and failures are
  not audited: `refusal(err)` (`internal/app/refusal.go`) tells the two apart, and `app.ErrStoreUnavailable`
  (no connection in time) and `app.ErrOverloaded` are failures though they are `UNAVAILABLE`
  `*domain.Error`s.
- The problem writer logs the first with its cause.
- A flow, account or identifier gone under the lock is the same `CHALLENGE_CLOSED`.
- Command secrets are `flow.Secret`.
- Event data types live in `internal/app/events.go` (`AccountActor` builds the actor).
- `handlers.NewAPI` takes the registration (nil keeps its operations at 501); `cmd/auth1/registration.go`
  builds it.
- API tests in `cmd/auth1/registration_test.go` run `serve` (`startServeConfig`, phones under +44 allowed;
  `regServer.metrics` is the metrics URL) with the real resolver; `linkToken(t, msg)` takes the token from a
  captured link.

## Resume (TDD-02 §4)

- `Flows.Resumable` (open registration and invitation flows whose account holds a current identifier with
  the value) and `Flows.ResumeCandidates` (open `resume` challenges by code to the value whose flows are
  open) lock nothing, take a limit, return newest first and see a flow past `expires_at` as closed.
- `Registration.lockAll` locks several flows in G-5 order: their accounts by id, then the flows by id, then
  each flow's challenges; a flow or account gone is left out.
- `RequestResume` (always nil but what is refused before any lookup, an unknown client, a foreign `Origin`,
  bot defence or a spent SMS budget, and a store failure; after the client check, L-14, then L-8) reuses
  each flow's open resume challenge or opens one, sends them with `Challenges.SendBatch` (one check of L-9
  and L-7 for the batch, then sends newest first while the long window has room; an empty batch still takes
  the address lock but is never refused), and closes the challenges it opened but could not send.
- `VerifyResume` (L-12) computes the code's MAC for 3 slots and counts the try on every live candidate; a
  candidate on an account at L-11 (`account.FactorLimit`, `Accounts.FailFactor`, from
  `rate_limits.factor_failures`) or whose identifier is no longer current cannot match.
- It consumes the newest match and replaces the handle (`resumeFlow`, shared with `ConfirmLink` for resume
  links, which also audit as `registration.resume`); no match is `FailFactor` on each candidate's account
  and the same `CODE_INVALID` without `attempts_left`.
- Tests run on PostgreSQL (`internal/app/resume_*_pg_test.go`, `cmd/auth1/resume_test.go`).

---
paths:
  - "internal/app/{accountcontrol,accountclose,mfareset,servicewrite,supportchange}*.go"
  - "internal/domain/account/**"
  - "internal/http/handlers/{accountcontrol,supportchange}*.go"
  - "cmd/auth1/{accountcontrol,supportoperations}*.go"
---

# Account control and support operations

## Account control (TDD-05 §6, SDD D-14)

- `app.AccountControl` (`NewAccountControl` refuses a missing dependency; `newAccountControl` in
  `cmd/auth1/accountcontrol.go`, mounted with `(*handlers.API).WithAccountControl(c, pw)`, nil: `501`) has
  `SetStatus`, `SetRoles` and `RevokeSessions` (and `Close` and `ResetMFA`: Support operations, below), and
  is the pattern for the other service writes.
- Each method calls `serviceWrites.run(ctx, w, action, accountID, op, render)`
  (`internal/app/servicewrite.go`), which refuses a write whose `Caller` is missing or not its key's, runs
  `op` through `Idempotency.Run`, so the key is the first lock, and audits a refusal
  (`IDEMPOTENCY_KEY_REUSED` included) after the transaction with its code only, on a context the caller's
  hang-up does not end (a replay would never audit it); a replay, a failure (5xx) and a body refused before
  `Run` are not audited, and an entry that cannot be written is logged.
- `op`, in order: `Accounts.GetForUpdate`; decide (a refusal is a `*domain.Error` and moves no version);
  write; `Outbox.Event`, the operation's own event first; `Notices.Send`; the success audit
  (`ServiceWrite.entry`); last, for an operation that answers with it, `record`.
- `DirectoryStore.Records` gives an account locked in the transaction the version its commit will set, so
  nothing may write an event after it, and it is read without values, so an answer never has `identifiers`.
- `ServiceWrite` is the `app.ServiceCaller` and the `app.IdempotencyRequest`; events carry
  `ServiceActor(w.Caller)`, and `Auth1-Actor` goes only there and into the audit's `on_behalf`.
- Status rules are `account.Transition` alone (`deleted` is refused before it: closing has its own
  operation); a no-op answers `200` with `changed: false` in the audit and no event of its own, and still
  moves the version by the lock.
- Sessions are revoked by `revokeAll`, which emits `account.sessions_revoked` only when there were any: with
  `revoke_sessions` (`status_change`, on a no-op too), when a role is removed and
  `roles.revoke_sessions_on_removal` is on (`roles_removed`; adding never does), or by `RevokeSessions`
  (`service_revoked`, with `notice_sessions_revoked`).
- Roles on a `pending` or `deleted` account are `STATUS_TRANSITION_INVALID`; `granted_by` is
  `service:<caller id>`.
- Handlers check only the body's shape before `Run` (`badField`; `gen.Routes` has refused a missing field, and a missing `roles` is never an empty set),
  build the `ServiceWrite` with `serviceWrite(ctx)`, render with `idempotency.Render` / `RenderError(ctx,
  pw, err)` and return the operation's wrapped `idempotency.Response`.
- Tests: `internal/app/accountcontrol*_pg_test.go` (`newControlEnv` over `newRefreshEnv`, `write(key,
  same)`), `internal/app/servicewrite_test.go`, `internal/http/handlers/accountcontrol_test.go`
  (`controlRig`) and `cmd/auth1/accountcontrol_test.go` (`TestAccountControlAPI`: T-13, and T-25 for the
  statuses `PUT` accepts, on one server; closing is T-27, below; `controlServer.write`).

## Support operations (TDD-05 §6, TDD-03 §6, TDD-02 §7.2, SDD D-11, D-14)

- all three go through `serviceWrites.run`.
- `AccountControl.Close` (`DELETE /v1/accounts/{accountId}`) decides by `account.Transition`;
  `Accounts.ApplyStatus` erases the credentials and retires the identifiers but ignores
  `Effects.CancelFlows` and `Effects.RevokeSessions`, so `Close` itself cancels the open flows of every
  `flow.Kinds()` (`account_closed`; a new kind is covered by being listed there), then revokes the sessions
  (`account_deleted`).
- It emits `account.deleted` alone, for a `pending` account too; an account already closed is `204`, audited
  `changed: false`.
- Personal data stays until `auth1 accounts erase`; the rows of an account closed while `pending` go with
  the purge (`jobs-and-retention.md`; `TestPurgeClosedAccounts`).
- `AccountControl.ResetMFA` uses `eraseMFA` (`mfa_reset`) whatever it finds, so an unconfirmed secret and a
  waiting enrolment or replacement end too; only a confirmed factor makes it revoke every session, send
  `notice_mfa_changed` (`change: reset`) and emit `account.mfa_reset`, else it is `204` with `changed:
  false`.
- `pending` and `deleted` are `STATUS_TRANSITION_INVALID`.
- Neither emits `account.sessions_revoked`.
- `app.SupportChange` (`NewSupportChange` over the built `IdentifierChange`; `newSupportChange` in
  `cmd/auth1/identifierchange.go`, mounted with `(*handlers.API).WithSupportChange(s, pw)`, nil: `501`)
  opens the same `email_change` flow with `openEmailChange` and `confirm_old: support`;
  `identifier_changes.confirm_old_email` cannot be set to it.
- Email only, an `active` account only, and a required `client_id` with a `link_base_url`.
- Nobody receives the flow's handle, a send refused by L-7 or L-9 is a 429 that rolls everything back and
  leaves the key free, and no per-IP limit applies.
- The flow keeps the service and its `Auth1-Actor` in `EmailChangeState.StartedBy` (set exactly with
  `support`), and `ConfirmEmailLink` passes it to `finish` as the event's actor; the confirmation's audit
  keeps the account as actor.
- `apply` with a service actor tells every address the account had, by `Notices.SendEach`, as the start
  does: each verified identifier once, by its own channel, the phone by SMS even when the deployment has an
  email type.
- So a deployment with phones needs the `sms.txt` of those two notices.
- `newIdempotency` in `cmd/auth1` builds the runs of every service write.
- Tests: `internal/app/accountclose_pg_test.go`, `mfareset_pg_test.go` (`newResetEnv`; `inTurn` runs two
  transactions in a set order), `supportchange_pg_test.go` (`newSupportEnv`) and
  `cmd/auth1/supportoperations_test.go` (T-27, T-33; `controlServer.write` with an empty operation closes
  the account).

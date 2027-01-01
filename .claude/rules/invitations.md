---
paths:
  - "internal/app/{invitations,bootstrap}*.go"
  - "internal/adapters/postgres/bootstrap*.go"
  - "internal/http/handlers/invitations*.go"
  - "cmd/auth1/{invitations,bootstrap}*.go"
---

# Invitations and bootstrap

## Invitations and bootstrap (TDD-02 §8, §8.1, SDD D-11)

- `app.Invitations` (`NewInvitations`; `newInvitations` in `cmd/auth1/invitations.go`, mounted with
  `(*handlers.API).WithInvitations(i, pw)`) is built over the `*Registration` an accepted invitation
  continues as, whose ports, policy and `Challenges` it uses, plus `Challenges` of its own with `LinkTTL` =
  `links.invitation_ttl` (the flow's lifetime too).
- `Create` goes through `serviceWrites.run`; `create` is the same operation for a service and for bootstrap
  (`inviter`: actor and `granted_by` `<kind>:<id>`).
- It stores a `pending` account with an unverified email, its roles and **no password**
  (`account.NewAccount.Password` nil), opens the flow and sends the link (`OpenInvitation`,
  `Messages.InvitationLink`, the only builder of the `display_name` reference).
- At least one role must be in the client's `allowed_roles`.
- It emits no event.
- A send refused by L-7 or L-9 is a 429 that rolls everything back and leaves the key free, since nothing
  can send an unaccepted invitation again.
- `Accept` takes the link's token, or the `FlowID` and `Handle` a resume gave; the policy and the hash come
  before its transaction (G-4), and every refusal rolls back, so the link stays usable.
- It verifies the email unless a resume has, sets the password, replaces the handle and opens registration's
  verification for each other type; the flow's expiry does not move.
- Until then `unaccepted(f)` makes `findFlow` (verify, resend, complete) and verification links answer
  `CHALLENGE_CLOSED`: never decide from `PendingTypes`, which a resume can empty while the account has no
  password.
- `Registration.Complete` serves both kinds: an invitation keeps its invited roles with their grants, and
  its `account.registered` has `client_id` `invitation`, a client id `config.Validate` refuses.
- `app.Bootstrap` is the job `bootstrap` (lock 6, `Every: 0`), built only when `loadBootstrap` (for `config
  check` and `serve`) finds an address in `bootstrap.emails_file`; it then needs a client with a
  `link_base_url` that allows every bootstrap role.
- An account past `pending` with a bootstrap role ends it; otherwise it judges each email alone
  (`BootstrapStore.Invited`, which is `ErrInvitationExpired` until flow expiry has released an expired one,
  so the run is retried), under the key `bootstrap:<bidx>` of the caller `system`; a refused send, a failure
  or a key still held with no open invitation (`ErrInvitationKeyHeld`) fails the run, so the scheduler
  retries it with a growing wait, and logs name an email by its line in the file alone.
- `challengeRules(cfg, linkTTL)` in `cmd/auth1` builds every flow's rules.
- Tests: `internal/app/invitations_*_pg_test.go` (`newInviteEnv`), `bootstrap_pg_test.go` (`newBootEnv`) and
  `cmd/auth1/invitations_test.go` (T-21, `inviteServer`, `TestBootstrapThroughServe`).

# TDD-02 — Flows and challenges

| Field | Contents |
|---|---|
| Status | Final |
| Version | 1.0 |
| Date | 2027-01-01 |
| SDD | [design.md](../design.md) 1.0: D-3, D-4, D-5, D-6, D-10, D-11, §8, §9 |
| Owner | Arafat Hasan |

How every multi-step interaction is built: the flow and challenge machinery, then each flow. The
second-factor steps inside flows are specified in TDD-03; token issuing in TDD-04. Endpoint paths
here match `api/openapi.yaml`, which is the final word on shapes.

## 1. Conventions

- Every step is one use case and one transaction `[tx]`, except password hashing, which happens before the transaction opens.
- A **handle** is sent in the JSON body as `handle`. A flow id in a path is never enough without it (I-20).
- A **second factor** in a body is `second_factor: {"totp": "123456"}` or `second_factor: {"recovery_code": "ABCDE-FGHJK"}`.
- Every failure is audited with the flow id and kind, never a secret.

## 2. Machinery

### 2.1 Flows

| Kind | Lifetime *(cfg)* | `state` (non-secret JSON) |
|---|---|---|
| `registration` | 24 h | `pending_types` |
| `invitation` | 72 h | `roles`, `accepted`, `pending_types` |
| `sign_in` | 10 min | `first_factor` (`pwd`, `sms`, `email`), `step` (`first_factor`, `second_factor`, `enrolment`), `device_id` |
| `password_reset` | 30 min | `started`, `proof` (`totp`, `sms`, `none`) |
| `email_change` | 24 h (`links.verification_ttl`, as its links) | `confirm_old` (`required`, `notify`, `support`), `old_confirmed`, `new_confirmed`; for `support`, `started_by` (`id`, `on_behalf_of`) |
| `phone_change` | 15 min (`flows.phone_change_ttl`) | — |
| `totp_replacement` | 10 min | — (the pending secret is in `flows.pending_secret`, encrypted) |

- **Opening** a flow draws a 256-bit handle (base64url, 43 characters) and stores its SHA-256.
- **Opening a flow of the same kind** for the same account cancels the previous open one (`close_reason = 'replaced'`, or `expired` when it is past `expires_at` and the expiry job (§2.5) has not closed it yet), except `sign_in`, where several may be open (several devices).
- **Finding** a flow: `SELECT … FROM flows WHERE id = $1 AND handle_hash = sha256($2) AND completed_at IS NULL AND cancelled_at IS NULL AND expires_at > now() FOR UPDATE`. No match answers `CHALLENGE_CLOSED`; the answer is the same for an unknown id, a wrong handle and an expired flow.
- **Closing** sets `completed_at` or `cancelled_at` with `close_reason` (`replaced`, `expired`, `account_closed`, `attempts`, `password_changed`, `identifier_taken`, `mfa_removed`, `mfa_reset`, `identifier_changed`), and closes the flow's open challenges (§2.3).

The columns behind this (`state`, `pending_secret`, `close_reason`, `attempts`) are in TDD-01 §4.

### 2.2 Secrets

| Kind | Generation | Stored |
|---|---|---|
| OTP | 6 digits *(cfg, ≥ 6)*, uniform from `crypto/rand` (rejection sampling, no modulo bias) | `HMAC-SHA256(mac_key, "otp|" ‖ challenge_id ‖ "|" ‖ code)` (TDD-01 §3.3); encrypted copy while open |
| Link token | 32 random bytes, base64url | SHA-256; encrypted copy while open |
| Handle | 32 random bytes, base64url | SHA-256 only |

**Verifying** an OTP:
1. Compute the MAC of the input and compare it in constant time with `secret_mac`.
2. Under the challenge row lock, increment `attempts` with `UPDATE … SET attempts = attempts + 1 WHERE id = $1 AND closed_at IS NULL AND attempts < max_attempts RETURNING attempts` (I-4).
3. On a wrong code, answer `CODE_INVALID` with `attempts_left`. At `max_attempts`, close the challenge (`exhausted`: no reason is stored; a challenge closed unconsumed with `attempts = max_attempts` is exhausted) and answer `CHALLENGE_CLOSED`. A resume code (§4) and a sign-in code (§5.2) answer `CODE_INVALID` without `attempts_left` in every such case.
4. For a resume code (§4), a reset step-up code (§6) and a phone-change code (§7.3), count the wrong code against the account's second-factor failures too (L-11, TDD-07 §3). A code of `/v1/registrations/{flowId}/verify` does not count there: its challenge's attempts and L-12 bound it. Nor does a sign-in code (§5.2): anyone who knows an address can ask for one, so counting it would let a stranger lock the owner's second factor, and refusing it with `RATE_LIMITED` would tell that the account exists. Its challenge's attempts, L-7, L-9 and L-12 bound it.

A **link token** is found by `secret_mac = sha256(token)` through the unique index, so there is no attempt counter: a wrong token simply matches nothing.

The emailed **link** is `<client.link_base_url><path>#token=<token>`, with the client of the
challenge's flow and the purpose's path: `/verify` for `verify_identifier`, `resume`,
`email_change_old` and `email_change_new` (the page posts the token to
`POST /v1/verification-links/confirm`), `/reset` for `reset_link` and `/invitation` for
`invitation` (`POST /v1/invitations/accept`). The resolver builds it at send time (TDD-06 §5, §6).

### 2.3 Challenges

| Purpose | Method | Target | Opened by |
|---|---|---|---|
| `verify_identifier` | the type's method | the identifier | registration, invitation acceptance |
| `resume` | the type's method | the identifier | resume (§4) |
| `invitation` | `email_link` | the invited email | invitation |
| `sign_in` | `sms_otp` or `email_code` | the sign-in identifier | OTP sign-in (§5.2) |
| `reset_link` | `email_link` (`recovery.via` is an email type, SDD D-10) | the recovery identifier | reset request |
| `reset_step_up` | `sms_otp` | the account's verified phone | reset start, when the proof is `sms` (§6) |
| `email_change_old` | `email_link` | the current email | email change, `confirm_old: required` |
| `email_change_new` | `email_link` | the new value (`target_value`) | email change |
| `phone_change` | `sms_otp` | the new value (`target_value`) | phone change |

Every challenge stores `target_bidx`, the blind index of the address it is sent to. Send limits use
it (TDD-07 §5).

**Closing** a challenge sets `closed_at`, and `consumed_at` when it was used, and sets `secret` to null in the same statement (I-5).

### 2.4 Sending and resending

**Sending** a challenge, inside the use case's transaction:
1. Check the send limits for `target_bidx` (TDD-07 §5). On refusal, answer `RESEND_TOO_SOON` or `RATE_LIMITED`.
2. Increment `sends`, set `last_sent_at` and record the send in `challenge_sends`, in one statement.
3. Write a delivery outbox row (TDD-06 §5): `request_id = <challenge id>:<sends>`.

**Resend** (`POST …/resend` with the handle and the identifier type):
- reuses the open challenge and its secret, and runs the same three steps;
- if the challenge has closed by expiry, opens a new one with a new secret;
- if it has closed because its attempts are exhausted, refuses during the cooldown (15 min *(cfg)*).

### 2.5 Expiry

A job runs every minute on the leader (TDD-08 §7), in batches of 500, until a batch comes back short:
1. **Challenges.** Close challenges past `expires_at`, `FOR UPDATE SKIP LOCKED`, which erases their
   secrets. They go first so that each is counted by its purpose (TDD-08 §5.2), whatever becomes of its flow.
2. **Pending registrations and invitations.** Select, without locks, the open `registration` and
   `invitation` flows past `expires_at` (`expires_at <= now()`) whose account is still `pending`. For each, `[tx]` in
   one transaction, in the lock order account, flow, challenges (G-5):
   - lock the account; skip it unless it is still `pending`;
   - lock the flow, re-checking that it is still open and past `expires_at`; skip it otherwise;
   - close the flow (`expired`) and its challenges, erasing their secrets (I-5);
   - retire every current identifier (I-12);
   - set the account `deleted` (`status_reason` stays null; `registered_via` keeps the origin);
   - emit `account.registration_expired` (actor `system`, `flow-expiry`);
   - audit `registration.expire`, with the flow id and kind.
3. **Other flows.** Close the other open flows past `expires_at` (`expired`) and their
   challenges, in one statement over rows taken `FOR UPDATE SKIP LOCKED`. It takes no account lock,
   so it does not wait for requests and never inverts the lock order; closing a flow is not a change to the
   account, so no version moves and nothing is emitted or audited.

In steps 1 and 3, a flow or challenge that a request holds locked is skipped and taken at the next
run; step 2 waits for the account's lock. A failure of one account is logged and the others go
on; a failure of the store ends the run, which then records no success.

The purge job deletes those `pending`-then-`deleted` accounts and their rows 7 days later *(cfg)*,
and likewise a `pending` account that a service closed (§9; TDD-01 §5). Both cancel the flow and set
the status in one transaction, which is how the purge knows them.

## 3. Registration

`POST /v1/registrations`, with `client_id`, `display_name`, `locale`, `identifiers: {type: value}`
and `password`:

1. The client exists and has `self_registration`; otherwise `VALIDATION_FAILED` on `client_id` (`unknown`). The per-IP registration window allows it, then bot defence does (TDD-07 §9); else `RATE_LIMITED`.
2. Every required type is present, and no unknown type. Each value normalises (`IDENTIFIER_NOT_ALLOWED`). When a type is verified by SMS and the SMS budget is spent, answer `UNAVAILABLE` (TDD-07 §6).
3. No value is another account's verified, current identifier (`IDENTIFIER_TAKEN`). This reveals that the value is taken: a product requirement (SDD §12).
4. The password passes the policy against these identifiers (`PASSWORD_REJECTED`). Hash it with Argon2id, outside the transaction.
5. `[tx]` In one transaction:
   - an account `pending`, with `registered_via = client_id`;
   - the identifiers, unverified;
   - the password credential;
   - a `registration` flow;
   - one `verify_identifier` challenge per identifier, each sent (§2.4).

   A send that the per-value limits (§2.4 step 1) refuse is skipped, silently: the challenge stays
   open and unsent, and the registration still answers `201`. The person resends later and meets the
   limits there. Refusing the registration would tell that someone else is registering the value,
   and the accounts sharing a value share its send budget (T-20). The SMS budget spent since step 2
   is not such a refusal: it rolls the registration back and answers `UNAVAILABLE`.
6. Answer `201` with `flow_id`, `handle`, `pending_types` and `expires_at`.

**Verify a code:** `POST /v1/registrations/{flowId}/verify` (`handle`, `identifier_type`, `code`).
**Verify a link:** `POST /v1/verification-links/confirm` (`token`).

On success, `[tx]`:
- set the identifier's `verified_at`. The unique index may refuse it: answer `IDENTIFIER_TAKEN` (I-1). The challenge is consumed, and the person must change the value (§12);
- close the challenge;
- remove the type from `pending_types`;
- emit `account.identifier_verified`.

**Complete:** `POST /v1/registrations/{flowId}/complete` (`handle`):
- if `pending_types` is not empty, answer `VERIFICATION_INCOMPLETE`;
- otherwise `[tx]`: set the account `active`, grant the client's `default_roles`, complete the registration flow, and emit `account.registered`. Then, by the client's `mfa`:
  - `required`: open a `sign_in` flow with `first_factor = pwd` and `step = enrolment`, and answer `202 MFA_ENROLMENT_REQUIRED` with its handle. Enrolment follows TDD-03 §4;
  - `optional`: complete the sign-in in the same transaction (§5.3, `amr` `["pwd"]`) and answer `200` with the tokens.

## 4. Resume

`POST /v1/registrations/resume` (`client_id`, `identifier` as `{type, value}`). Always `202`, whatever is found; only the refusals of step 1, made before any lookup, are told. An unknown `client_id` is `VALIDATION_FAILED`, as at registration; the flows are found whatever client opened them.

1. When bot defence refuses, answer `RATE_LIMITED` (TDD-07 §9). When the type is verified by SMS and the SMS budget is spent, answer `UNAVAILABLE` (TDD-07 §6). Normalise; on failure still answer 202.
2. Find the open `registration` and `invitation` flows whose account holds a **current** identifier with this blind index, at most 3, newest first.
3. `[tx]` For each flow, reuse its open `resume` challenge on that identifier, or open one (a new secret, closing an expired one), so a flow has at most one open resume code. The messages go to one value and share one check of the per-value send limits (TDD-07 §5): the request is one send for the short window, and each message is recorded, so each counts in the long window. They are sent newest flow first, as many as the long window and, by SMS, the SMS budget have room for. A refusal sends none and still answers 202. A challenge the request opened and could not send is closed in the same transaction: a resume code alone resumes a flow, so a code nobody received must not stay open.

**Following it:**
- an emailed link goes to `POST /v1/verification-links/confirm`;
- a code goes to `POST /v1/registrations/resume/verify` (`identifier`, `code`). The request has no flow id: `resume` answers 202 with no body and the message carries only the code, so the code picks the flow (I-20).

Verifying a code:
1. Normalise the identifier. Find the open `resume` challenges with its blind index whose flows are open, at most 3, newest first: the candidates. None answers as step 4 does.
2. `[tx]` Lock the candidates' accounts in id order, then each flow, then its challenges (G-5). Compute the input's MAC for each candidate (each MAC is bound to its challenge id, §2.2) and compare in constant time.
3. The try counts on every candidate (§2.2 step 2), so several open flows give no more guesses than one. A candidate whose attempts are used up closes (`exhausted`).
4. No match: answer `CODE_INVALID` without `attempts_left`, whether there are candidates, open or exhausted, or none, as §5.2 does for a sign-in code. `resume` always answers 202, so its verify must not tell whether a flow holds the value. L-12 has counted the attempt per IP; count the failure against each candidate's account (L-11). A candidate whose account has reached L-11 cannot match: its try still counts, and its code fails too, so the answer stays `CODE_INVALID`, never `RATE_LIMITED`.
5. A match picks its flow (the newest that can match, should two codes match). Its challenge is consumed; the other candidates stay open. A candidate whose identifier is no longer current under the lock cannot match either, and is treated as every other wrong try (§2.2 step 3).

On success, in the same transaction:
- the identifier becomes verified, if it was not. The unique index may refuse it: answer `IDENTIFIER_TAKEN` (I-1), with the challenge consumed and no new handle, as in §3;
- the flow's handle is replaced (I-20: the old one stops working);
- answer `200` with `flow_id`, the new `handle` and `pending_types`. For an invitation the answer has `accepted`, by code and by link alike; while it is false, the client continues with acceptance (§8), giving `flow_id` and the new `handle` in place of the link token, and a link's `complete` is false whatever `pending_types` holds.

## 5. Sign-in

### 5.1 Password

`POST /v1/sessions` (`client_id`, `identifier` as `{type, value}`, `password`):

1. `password` must be in the client's `first_factors`, and the type must be a sign-in type for this deployment. Then check the per-IP sign-in window.
2. Find the account through a **verified, current** identifier of that type. If none matches, verify against the dummy hash and answer `INVALID_CREDENTIALS`.
3. Read the device cookie (TDD-07 §4), choose the throttle bucket, and refuse with `SIGN_IN_DELAYED` while it is delayed.
4. Verify the Argon2id hash, outside a transaction.
5. **On failure** `[tx]`: increment the bucket's failures and set its delay; then audit, outside the transaction, so that an entry that cannot be written does not leave the failure uncounted. Both are written even when the client has disconnected. Answer `INVALID_CREDENTIALS`.
6. **On success**, by status:
   - `deleted`: answer `INVALID_CREDENTIALS`.
   - `pending`: answer `REGISTRATION_INCOMPLETE`.
   - `suspended` or `banned` with `restricted_sign_in: false`: answer `ACCOUNT_RESTRICTED`.
7. Check that roles ∩ client roles is not empty, else `ROLE_NOT_PERMITTED`.
8. `[tx]` Lock the account and re-read the identifier, the password's `changed_at`, the status and the roles (steps 2–7), and the TOTP factor (step 9). A password changed since step 4 (a later `changed_at`; a rehash keeps it) or an identifier no longer the account's answers `INVALID_CREDENTIALS` (not counted as a failure); a changed status or role set is decided again by steps 6–7. Reset the bucket and rehash if the parameters are old (TDD-03 §1).
9. Decide the second step (TDD-03 §3.4):
   - the account has a confirmed TOTP: open a `sign_in` flow (`first_factor = pwd`, `step = second_factor`) and answer `202 MFA_REQUIRED`;
   - it has none and the client has `mfa: required`: open it at `step = enrolment` and answer `202 MFA_ENROLMENT_REQUIRED`;
   - otherwise complete the sign-in in this transaction (§5.3), with no flow, and answer `200` with the tokens.

### 5.2 OTP as the first factor

Only for clients with `otp` in `first_factors`, and identifier types with `sign_in: true`.

1. **Request.** `POST /v1/sessions/otp` (`client_id`, `identifier`).
   1. The client exists (`VALIDATION_FAILED` on `client_id`, `unknown`), admits the `Origin`, and has `otp` in its `first_factors` (`client_id`, `not_allowed`). The type is a sign-in type reached by the client's `otp_channel` (`identifier.type`, `not_allowed`).
   2. Check the per-IP sign-in window (L-2), then the per-IP send window (L-8). Both answer `RATE_LIMITED`: they are checked before any lookup, so they say nothing about the account. Nor does a refusal by bot defence (`RATE_LIMITED`, TDD-07 §9) or, for a client whose `otp_channel` is `sms`, by a spent SMS budget (`UNAVAILABLE`, TDD-07 §6), checked next.
   3. From here the answer is always `202` with a `handle` and `expires_at`, when the code stops working (`otp.ttl` from now). Both are made before the lookup.
   4. If a verified, current identifier matches an account that may sign in on the client (its status and roles, §5.1 steps 6–7), `[tx]`: open a `sign_in` flow (`first_factor` = `sms` or `email`, `step = first_factor`) with one `sign_in` challenge by `sms_otp` or `email_code`, sent.
   5. Otherwise, or when L-7, L-9 or an SMS budget spent since step 2 refuses the send, nothing is opened or sent, and the handle matches nothing. A sign-in already in progress stays as it was, whoever asked again. The client cannot tell that its request was refused, so it keeps the handle of the last code the person received until that handle's `expires_at`: only that one goes with the code.
2. **Verify.** `POST /v1/sessions/otp/verify` (`handle`, `code`), after L-12.
   - The flow must be a `sign_in` at `first_factor`, whose client admits the `Origin`. `[tx]` Lock the account, the flow and the challenge, and try the code (§2.2); a wrong try commits. The challenge's identifier must still be the account's, verified and current; otherwise the code is spent.
   - **Every miss gives one answer**, `CODE_INVALID` without `attempts_left`: a wrong, exhausted, expired or used code, an unknown handle, one of another step or kind, an `Origin` the flow's client does not admit, an identifier or an account no longer there. The audit's `failed` says which: `handle`, `client`, `step`, `origin`, `code`, `closed`, `identifier` or `account`.
   - On the right code, in the same transaction, the status and the roles are decided again (§5.1 steps 6–7): `ACCOUNT_RESTRICTED` or `ROLE_NOT_PERMITTED` rolls back, and only somebody with the code sees it. Then the second step is decided as in §5.1 step 9. The flow moves to it **under a new handle**, keeping its `expires_at`: `202 MFA_REQUIRED` or `202 MFA_ENROLMENT_REQUIRED`. With no second step the sign-in completes (§5.3) and answers `200` with the tokens.
   - The device cookie goes on the flow or the session, as in §5.1. A code sign-in neither waits for the password throttle (L-3) nor resets it.

**Telling accounts apart.** Whether or not it sends, a request for a value that normalises takes the
per-address lock and counts the address's sends (I-21), and every request past the per-IP limits is
audited; a verification computes one MAC, whether or not the handle is known. *(guideline)* A hit still does more work than a miss: it writes the flow, the challenge and
the delivery row. The answers are kept the same, not the timing. Registration already reveals
verified identifiers, and the per-IP limits bound the number of samples.

**Accepted risk: blocked sends.** Anyone who knows an address can ask for codes to it. Five requests an
hour use up its sends (L-7), and three wrong codes start the 15-minute pause (L-9); both hold for every
message with a code or a link to that address. Its owner's reset (§6) then answers `202` and sends
nothing, as do their own requests for a code; for a phone, the reset's SMS step-up is refused. The
password sign-in is untouched. L-8 and L-12 slow a single source only.

### 5.3 Second factor and completion

The second step, when there is one, is specified in TDD-03 §3 and §4. Completing a sign-in `[tx]`, whether
after the first factor alone or after the second:
- re-reads the status;
- ends the session whose refresh cookie the request carries (TDD-04 §2);
- creates a full or restricted session (TDD-04 §2);
- completes the flow, when there is one;
- audits `sign_in`;
- sends the optional new-sign-in notice, on every completed sign-in when `delivery.notices.new_sign_in` is on.

## 6. Recovery

A deployment with no identifier type of the email channel has no password reset: auth1 warns of it when it starts, and
the three operations answer `501` without a `code` to a request that binds (SDD D-10, §10).

1. **Request.** `POST /v1/password-resets` (`client_id`, `value` of type `recovery.via`). Always `202`, but, before any lookup, `422` for a client that is unknown or has no `link_base_url` and `RATE_LIMITED` when bot defence refuses (TDD-07 §9).
   - If a verified, current identifier matches an account that is `active`, `suspended` or `banned`, `[tx]`: open a `password_reset` flow with a `reset_link` challenge, sent. The per-account reset limit (3/h) and the per-value send limits apply. A request that would send nothing opens nothing, so the previous link stays valid.
   - Every value that normalises takes the per-address lock and counts its sends (I-21), whether it sends or not, so the lock does not tell a hit from a miss. *(guideline)* A hit still does more work than a miss; the answer, not the timing, is what §8.1 keeps the same.
   - The link is `<client.link_base_url>/reset#token=<token>`. Using a fragment keeps the token out of server logs and `Referer` headers.
2. **Start.** `POST /v1/password-resets/start` (`token`). Find the challenge, open and of purpose `reset_link`. Choose the proof and mark `started`:
   - `totp` when the account has a confirmed TOTP (a TOTP code or a recovery code);
   - otherwise `sms` when `recovery.sms_step_up` is on and the account has a verified, current phone. `[tx]` open a `reset_step_up` challenge to that phone and send it (`password_reset_code`; the per-value send limits and the SMS budget apply, and a refusal opens nothing);
   - otherwise `none`.

   Answer `200` with `flow_id`, `proof` and, for `sms`, `masked_phone` (the last 4 digits).
3. **Complete.** `POST /v1/password-resets/{flowId}/complete` (`token`, `new_password`, and `second_factor` for `totp` or `code` for `sms`):
   1. Check the policy, then hash, before any transaction (G-4). The TOTP code must be verified under the account lock (I-19), inside the change transaction, so the hash comes first. Accepted risk: a link holder without the proof can learn that a password is refused, for example `contains_identifier`.
   2. Verify the proof: the SMS code (§2.2) in a transaction of its own, so a wrong try commits (I-4); the second factor (TDD-03 §3) inside the change transaction. Failures count, and 5 close the flow. A step-up code consumed already passes without the code: it was proven by a request with the same token whose change failed, and the retry still needs the token and an open link.
   3. `[tx]`:
      - decide the proof again; a different one is `CHALLENGE_CLOSED`;
      - store the hash;
      - consume the challenge and complete the flow;
      - cancel the account's open `sign_in`, `email_change` and `phone_change` flows (`password_changed`): one may have passed the old password;
      - revoke every session and clear the sign-in throttles (TDD-07 §4);
      - leave the status and the TOTP factor unchanged;
      - send the `notice_password_changed` notice with `how: reset` (TDD-06 §7);
      - emit `account.password_reset`.
   4. Answer `204`.

## 7. Identifier changes

### 7.1 Email, by the account

`POST /v1/me/email-changes` (`current_password`, `second_factor` when the account has TOTP, `new_email`), with a full session:

1. The session's client must have a `link_base_url`, else `VALIDATION_FAILED` (without `errors`): no link could be sent. Normalise the value (`IDENTIFIER_NOT_ALLOWED`). Check L-8, once per message (two for `required`). None of these depends on the password, so they say nothing about it.
2. Reauthenticate (TDD-03 §5).
3. `[tx]`:
   - the new value must differ from the current email (`VALIDATION_FAILED` on `new_email`, `not_allowed`) and must not be another account's verified email (`IDENTIFIER_TAKEN`). Both are answered only after the second factor has passed;
   - open an `email_change` flow with `confirm_old` from configuration, or `notify` when the account has no current email, for as long as its links live;
   - open an `email_change_new` challenge (`target_value`, `target_bidx` = the new value), and, if `required`, an `email_change_old` challenge on the current identifier, and send them all or none: a send that L-7 or L-9 refuses rolls everything back, so a previous change stays open;
   - if `notify`, send the old address, when there is one, the `email_change_requested` notice.
4. Answer `202` with `flow_id` and `expires_at`.

**Confirming** a link (`POST /v1/verification-links/confirm`) consumes it and marks its side, `[tx]`.
The account must be `active`; under `required`, the old address must still be its current email.
Otherwise the answer is `CHALLENGE_CLOSED` and nothing is written. The answer's `complete` says
whether the change applied. When the flow's requirement is met, in the same transaction:
- retire the old identifier, if any;
- insert the new one, current and verified;
- cancel the account's open `sign_in` flows (`identifier_changed`): one may have passed a code sent to the old identifier;
- complete the flow;
- send the `identifier_changed` notice to the **old** address (resolved as retired, TDD-06 §7);
- emit `account.identifier_changed`, without `previous_identifier_id` when there was no old one.

**Losing a race.** The unique index decides whether another account has verified the value
meanwhile. If so, the retirement and the insertion are rolled back to a savepoint, so the old
identifier stays current; the challenge stays consumed, the flow is cancelled (`identifier_taken`),
and the answer is `IDENTIFIER_TAKEN`. The person starts again with another value.

### 7.2 Email, by support

`POST /v1/accounts/{id}/identifier-changes` (`accounts:identifiers:write`, `Idempotency-Key`,
`Auth1-Actor`; `client_id`, `identifier: {type: email, value}`):

1. The client must be configured and have a `link_base_url`, else `VALIDATION_FAILED` on `client_id` (`unknown`, `not_allowed`): the link opens on its site. Only an email can be changed: another type is `VALIDATION_FAILED` on `identifier.type` (`not_allowed`). Normalise the value (`IDENTIFIER_NOT_ALLOWED`). No per-IP limit applies to a service.
2. `[tx]`, under the account's lock:
   - the account must be `active`, else `STATUS_TRANSITION_INVALID`: a link of any other would not apply;
   - the new value must differ from the current email (`VALIDATION_FAILED` on `identifier.value`, `not_allowed`) and must not be another account's verified email (`IDENTIFIER_TAKEN`);
   - open the flow of §7.1 with `confirm_old = support`, whatever the configuration, and `started_by`: the caller's id and its `Auth1-Actor`. It replaces an open email change of the account. Its handle is given to nobody;
   - open one `email_change_new` challenge and send it. A send that L-7 or L-9 refuses is `429`: everything rolls back, a previous change stays open and the key stays free (TDD-05 §4);
   - send the `email_change_requested` notice to **every** verified, current identifier of the account, each by its own channel;
   - audit with the caller and the actor.
3. Answer `202` with `flow_id` and `expires_at`.

**Confirming** the link is §7.1's, with two differences: `account.identifier_changed` names as its
actor the service in `started_by`, since the request that confirms has no service caller; and the
`identifier_changed` notice goes to the old address (resolved as retired) and to every other
verified identifier of the account, each by its own channel. The confirmation's audit entry names
the account, with `confirm_old: support`, which a refused confirmation's entry has too.

A password change or reset cancels a support change like any other email change (SDD D-7); support
starts it again. Support cannot change a phone in 1.0: a code needs the flow's handle and a session,
and neither support nor the person has both. A person who lost a phone signs in and uses §7.3.

### 7.3 Phone

1. `POST /v1/me/phone-changes` (`current_password`, `second_factor` when the account has TOTP, `new_phone`):
   - normalise and check L-8, then reauthenticate, as §7.1 does;
   - `[tx]`: the new value must differ from the current phone and not be another account's verified phone, as in §7.1; open a `phone_change` flow with a `phone_change` challenge to the new number, sent. A refused send rolls everything back;
   - answer `202` with `flow_id`, `handle` and `expires_at`.
2. `POST /v1/me/phone-changes/{flowId}/verify` (`handle`, `code`), with a full session of the flow's account, any of them; another account's flow is `CHALLENGE_CLOSED`. L-11 is checked before the code. A wrong code counts on the challenge (I-4), the flow (L-10) and the account (L-11). On success, `[tx]`:
   - retire the old phone, if any, and insert the new one, verified. A lost race ends as in §7.1;
   - cancel the open `sign_in` flows, as in §7.1;
   - complete the flow;
   - send the account's email the `identifier_changed` notice (the old phone, when the deployment has no email type);
   - emit `account.identifier_changed`.
3. `POST /v1/me/phone-changes/{flowId}/resend` (`handle`), with the same session rule: §2.4's resend, to the flow's number. With the default values, `otp.cooldown` lasts as long as the flow, so once a code has used up its tries the flow ends before the cooldown does. L-9 is kept per number, so a new start to the same number is refused until the cooldown has passed; one to another number is not.

## 8. Invitations

1. **Invite.** `POST /v1/invitations` (`accounts:invite`, `Idempotency-Key`, `Auth1-Actor`; `email`, `display_name`, `client_id`, `roles`, `locale`, by default `locales.default`):
   - the client must be configured and have a `link_base_url`: else `VALIDATION_FAILED` on `client_id`;
   - every role must be in the catalog (`ROLE_UNKNOWN`), and at least one in the client's `allowed_roles`: else `VALIDATION_FAILED` on `roles` (`not_allowed`), since completing would end in `ROLE_NOT_PERMITTED`. The others are kept for other clients (SDD D-6);
   - the email must not be another account's verified email (`IDENTIFIER_TAKEN`). An unverified one does not block, as at registration;
   - `[tx]`: create an account `pending` with `registered_via = 'invitation'`, no password, an unverified email identifier, the roles with their `granted_by`, an `invitation` flow and an `invitation` challenge, both for `links.invitation_ttl`, sent. The flow's handle is drawn and given to nobody. `pending_types` holds the email and every other type the policy requires;
   - a send refused by L-7 or L-9 refuses the invitation: `RESEND_TOO_SOON` or `RATE_LIMITED`, everything rolled back, the key unused. Nothing can send an unaccepted invitation again, so one created unsent would be stranded;
   - answer `201` with the account's directory record, without values (TDD-05 §6). No event: `account.registered` comes at completion.
2. **Accept.** `POST /v1/invitations/accept` (`token`, or `flow_id` and `handle` after a resume (§4); `password`; `identifiers` for the other required types; `locale`):
   1. Find the flow by its `invitation` challenge, or by id and handle. It must be open and not accepted, with its invitation challenge open: else `CHALLENGE_CLOSED`. Only a resume gives anyone a handle to an unaccepted invitation, and it proves the same mailbox as the link.
   2. Check the identifiers (every required type but the email, which is refused here; a value verified by another account is `IDENTIFIER_TAKEN`) and the policy (the password against all identifiers), then hash.
   3. `[tx]`:
      - verify the email (unique index), unless a resume already has;
      - store the password, and the locale when given;
      - insert the other identifiers, unverified, with one `verify_identifier` challenge each, living as at registration, sent (one the per-value limits refuse stays open for a resend, §3; a spent SMS budget rolls the acceptance back with `UNAVAILABLE`, TDD-07 §6);
      - set `accepted`, replace the handle, and consume the invitation challenge.
   4. Answer `200` with `flow_id`, `handle`, `pending_types` and `expires_at`, which acceptance does not move.

   Every refusal, `IDENTIFIER_TAKEN` on the email included, rolls back, so the invitation stays usable and a retry gets the same answer.
3. **Verify and complete.** The flow continues on the registration endpoints (`/v1/registrations/{flowId}/verify`, `/resend`, `/complete`), which accept `invitation` flows once they are accepted; before, each answers `CHALLENGE_CLOSED`, whatever `pending_types` holds. `complete` grants the invited roles instead of the client's defaults, keeping who granted them, emits `account.registered` with `client_id: invitation`, and continues by the invitation client's `mfa`, as for a registration (§3): `202 MFA_ENROLMENT_REQUIRED` or `200` with the tokens.

### 8.1 Bootstrap

At start-up, the leader checks whether an account **past `pending`** and not `deleted` holds a role
in `bootstrap.roles`. If one does, bootstrap is finished: there is someone who can invite others.
A `pending` account is not a holder, or a crash after the first invitation would leave the other
emails uninvited.

If none does, it takes the emails of `bootstrap.emails_file` one by one, each in its own
transaction. An email that a `pending` account holds as a current identifier, together with a
bootstrap role, is already invited and is skipped. Any other is invited as §8 describes:
- with the roles of `bootstrap.roles`, on the first client that has a `link_base_url` and whose
  `allowed_roles` include all of them;
- with the email's local part as the display name, which the person can change, and
  `locales.default` as the locale;
- with the actor and `granted_by` `system:bootstrap`, and the idempotency key
  `bootstrap:<email bidx>`, which settles two leaders overlapping.

An invitation that expired is sent again at the next start. If the expiry job has not released its
account yet, the run fails, and a retry sends it. While the key is kept
(`retention.idempotency_keys`), an email whose account closed or expired since, or that was invited
with other settings, cannot be invited again: the run fails, and a retry after that sends it. An
email that is `IDENTIFIER_TAKEN` is logged by its line in the file, never its value, and skipped. A
refused send or a failure does not stop the other emails; the run then fails, and the scheduler tries
it again (TDD-08 §7).

**The file** is UTF-8 with one address per line. Blank lines and lines starting with `#` are
ignored, and an address repeated after normalisation counts once. An empty path or a file with no
address turns bootstrap off. TDD-08 §3.1 has what start-up refuses.

## 9. Closing an account

`DELETE /v1/accounts/{id}` (`accounts:delete`, `Idempotency-Key`). `[tx]` In one transaction:
- lock the account and set it `deleted`;
- cancel its open flows (`account_closed`) and close their challenges;
- revoke every session;
- delete the password credential, the TOTP factor and the recovery codes;
- retire every identifier;
- emit `account.deleted`, whatever the status was, `pending` included: the inviting service holds the account's id;
- audit with the caller and the actor.

Answer `204`. An account already `deleted` is `204` too: nothing is emitted, and the audit says
`changed: false`. `account.sessions_revoked` is not emitted, since `account.deleted` implies it. No
notice is sent: the product decides how to tell the person.

## 10. Errors by step

| Step | Possible codes |
|---|---|
| Register | `VALIDATION_FAILED`, `IDENTIFIER_NOT_ALLOWED`, `IDENTIFIER_TAKEN`, `PASSWORD_REJECTED`, `RATE_LIMITED`, `UNAVAILABLE` |
| Verify, resend | `CODE_INVALID`, `CHALLENGE_CLOSED`, `IDENTIFIER_TAKEN`, `RESEND_TOO_SOON`, `RATE_LIMITED`, `UNAVAILABLE` |
| Complete | `VERIFICATION_INCOMPLETE`, `CHALLENGE_CLOSED`, `ROLE_NOT_PERMITTED` |
| Invite | `VALIDATION_FAILED`, `ROLE_UNKNOWN`, `IDENTIFIER_NOT_ALLOWED`, `IDENTIFIER_TAKEN`, `IDEMPOTENCY_KEY_REUSED`, `RESEND_TOO_SOON`, `RATE_LIMITED`, `UNAVAILABLE` |
| Accept | `VALIDATION_FAILED`, `CHALLENGE_CLOSED`, `IDENTIFIER_NOT_ALLOWED`, `IDENTIFIER_TAKEN`, `PASSWORD_REJECTED`, `RATE_LIMITED`, `UNAVAILABLE` |
| Support change | `VALIDATION_FAILED`, `NOT_FOUND`, `STATUS_TRANSITION_INVALID`, `IDENTIFIER_TAKEN`, `IDENTIFIER_NOT_ALLOWED`, `IDEMPOTENCY_KEY_REUSED`, `RESEND_TOO_SOON`, `RATE_LIMITED`, `UNAVAILABLE` |
| Sign in | `INVALID_CREDENTIALS`, `SIGN_IN_DELAYED`, `REGISTRATION_INCOMPLETE`, `ACCOUNT_RESTRICTED`, `ROLE_NOT_PERMITTED`, `RATE_LIMITED`, `UNAVAILABLE` |
| Request a sign-in code | `VALIDATION_FAILED`, `RATE_LIMITED`, `UNAVAILABLE` |
| Verify a sign-in code | `CODE_INVALID`, `ACCOUNT_RESTRICTED`, `ROLE_NOT_PERMITTED`, `RATE_LIMITED`, `UNAVAILABLE` |
| Reset | `VALIDATION_FAILED`, `CHALLENGE_CLOSED`, `CODE_INVALID`, `PASSWORD_REJECTED`, `RESEND_TOO_SOON`, `RATE_LIMITED`, `UNAVAILABLE` |
| Changes | `VALIDATION_FAILED`, `REAUTHENTICATION_REQUIRED`, `ACCOUNT_RESTRICTED`, `SIGN_IN_DELAYED`, `IDENTIFIER_TAKEN`, `IDENTIFIER_NOT_ALLOWED`, `CODE_INVALID`, `CHALLENGE_CLOSED`, `RESEND_TOO_SOON`, `RATE_LIMITED`, `UNAVAILABLE` |

Any step also answers `UNAVAILABLE` when it gets no database connection in time (TDD-07 §7), and
`VALIDATION_FAILED` when its body lacks a required field (SDD §10).

## 11. Implementation guidelines *(guideline)*

- One application service per flow family (`Registration`, `SignIn`, `Recovery`, `IdentifierChange`, `Invitation`), sharing a `Flows` component that owns §2. Keep step logic in the domain as pure functions over (flow, challenge, account, now) that return decisions, so the state × flow matrix (SDD §8.1) is unit-testable without a database.
- Build the response from the decision after commit. Send nothing to the network before commit: the outbox does that.
- Use table-driven tests for every row of §10.

## 12. To be detailed

- A registration whose identifier loses the race at verification (`IDENTIFIER_TAKEN`): an endpoint to replace that one value inside the flow (`PUT /v1/registrations/{flowId}/identifiers/{type}`), or start again. Proposal: replace in the flow.
- Whether the resume message reuses the verification message type or has its own (`auth.registration_resume_link`).

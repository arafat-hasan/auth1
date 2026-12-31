# SMS budget exhausted, or suspected toll fraud

Alerts: `Auth1SMSBudgetLow`, `Auth1SMSBudgetExhausted`.

## What it means

auth1 sends at most `rate_limits.sms_budget_per_hour` text messages in an hour (UTC), for the whole
deployment. The limit exists because every message costs money: in **toll fraud**, an attacker requests
codes to numbers that earn them a share.

`Auth1SMSBudgetLow`: less than 10% of this hour is left. `Auth1SMSBudgetExhausted`: nothing is, and until
the hour ends:

- a request that needs a text message answers `503` with `Retry-After`: registration or an accepted invitation with a phone, sign-in by SMS code, a phone change, a password reset that asks for an SMS code;
- a security notice by SMS is skipped, and the audit log says so;
- everything by email, password sign-in and TOTP work as before.

The budget comes back by itself at the next full hour.

## Confirm

```promql
min(auth1_sms_budget_remaining)
```

```promql
max(auth1_sms_budget_limit)
```

Is it a busy hour or an attack? Compare the hours:

```sql
-- role: auth1_app
SELECT hour, sent FROM sms_budget ORDER BY hour DESC LIMIT 48;
```

What the messages of the last hour were for:

```sql
-- role: auth1_app
SELECT c.purpose, count(*) AS sends, count(*) FILTER (WHERE c.consumed_at IS NOT NULL) AS used
FROM challenge_sends s JOIN challenges c ON c.id = s.challenge_id
WHERE c.method = 'sms_otp' AND s.sent_at > now() - interval '1 hour'
GROUP BY c.purpose
ORDER BY sends DESC;
```

Where the requests come from:

```sql
-- role: auth1_app
SELECT action, client_id, set_masklen(ip, CASE family(ip) WHEN 4 THEN 24 ELSE 48 END)::cidr AS network, count(*)
FROM auth_audit
WHERE at > now() - interval '1 hour'
  AND action IN ('registration.start', 'registration.resend', 'registration.resume_request',
                 'invitation.accept', 'sign_in.otp_request', 'phone_change.start', 'phone_change.resend', 'password_reset.start')
GROUP BY 1, 2, 3
ORDER BY count(*) DESC
LIMIT 20;
```

**Signs of fraud:** many sends and few `used`; one purpose far above its usual share; one network, or
many with one request each; a rise at night. **Signs of real demand:** most codes used, and sign-ins and
registrations up in proportion.

The numbers themselves are encrypted. The SMS provider's report has their countries.

## Act

### It is real demand

1. Agree the cost with the budget's owner.
2. Raise `rate_limits.sms_budget_per_hour` in the configuration
   ([how](README.md#change-a-secret-or-the-configuration)) and restart:

   ```bash
   kubectl rollout restart deployment/auth1 && kubectl rollout status deployment/auth1
   ```

   The new limit applies to the current hour at once.

### It is fraud, or you are not sure

**Do not raise the budget:** it is doing its work, and its end is the most that can be lost in an hour.

1. Block the networks of the last query at the ingress.
2. Check that Redis is up: without it the per-IP limits do not apply. See [Redis down](redis-down.md).
3. If a country is abused, take its calling code out of `identifiers.phone.calling_codes` and restart.
   **Disruptive:** nobody can register or sign in with a number of that country until it is back.
   If it is the **only** code and phones are `required` or used for `sign_in`, auth1 refuses the empty list
   and the new pods do not start: use step 4 instead.
4. If the attack goes on, set `rate_limits.sms_budget_per_hour` to 1 and restart. **Disruptive:** that
   stops text messages for everybody. 0 is refused while an SMS method is configured.
5. Ask the SMS provider to block the destinations, and for a report of the hour.

## Verify

- `min(auth1_sms_budget_remaining)` is above 10% of the limit after the next full hour, and stays there.
- `sum(rate(auth1_sms_sent_total[15m]))` is back to its usual rate.
- The query of the last hour's purposes shows most codes used.

## Roll back

Put the calling codes, the budget and the ingress rules back when the attack has ended, and restart.
Watch the first hour.

Security notices that were skipped are not sent later. These are the changes whose owners were not told:

```sql
-- role: auth1_app
SELECT at, account_id, action, details
FROM auth_audit
WHERE at > now() - interval '1 day' AND (details ? 'notice_skipped' OR details ? 'recovery_code_notice_skipped')
ORDER BY at;
```

## Escalate

- Security and the SMS provider, for any suspected fraud.
- The budget's owner, before you raise it.
- The auth1 owner, if messages are sent and the audit shows no requests for them.

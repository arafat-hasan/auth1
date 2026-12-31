# Refresh-reuse spike

Alert: `Auth1RefreshReuse`.

## What it means

A refresh token works once: each refresh returns the next one. A token presented again after the
`tokens.refresh_reuse_grace` window (10 s) means that two parties hold it, and auth1 cannot tell the thief
from the owner. So it **revokes the whole session**, and the person must sign in again.

A few a day are normal. The alert fires when the last hour has at least 5 and more than 3 times the
usual. The causes, most likely first:

- a client application with a bug: it keeps an old token after a crash, or two parts of it each keep their own copy. Two refreshes at once are not enough: within the window both are answered. A new release is the usual start;
- a network that loses answers, so that clients retry with the old token late;
- **stolen refresh tokens**.

auth1 has already done what protects the accounts. Your task is to find the cause.

## Confirm

Which client, and how it compares:

```promql
sum by (client, result) (increase(auth1_refresh_total[1h]))
```

Who is affected, by client and hour:

```sql
-- role: auth1_app
SELECT date_trunc('hour', at) AS hour, client_id, count(*) AS reuses, count(DISTINCT account_id) AS accounts
FROM auth_audit
WHERE action = 'refresh_reuse' AND at > now() - interval '1 day'
GROUP BY 1, 2
ORDER BY 1 DESC, 3 DESC;
```

Did the token come from another place than the sign-in? For each reuse of the last hour, the address
that presented the old token and the address of the sign-in that began the same session:

```sql
-- role: auth1_app
SELECT r.at, r.client_id, r.account_id, r.ip AS reused_from, i.ip AS signed_in_from
FROM auth_audit r
LEFT JOIN LATERAL (
    SELECT ip FROM auth_audit s
    WHERE s.action = 'sign_in' AND s.account_id = r.account_id
      AND s.details->>'session_id' = r.details->>'session_id'
    LIMIT 1
) i ON true
WHERE r.action = 'refresh_reuse' AND r.at > now() - interval '1 hour'
ORDER BY r.at DESC
LIMIT 50;
```

`signed_in_from` is empty when `retention.audit_client_details` has cleared the address.

**A client bug looks like:** one client, many accounts, the same address in both columns, a start at a
release. **Theft looks like:** few addresses or one network in `reused_from` for many accounts, far from
`signed_in_from`. Mobile networks change addresses often: one difference proves nothing.

## Act

### A client bug

1. Tell the client's owner: the client id, the start, and that it must refresh **once at a time** and
   store the new token before it uses it.
2. Ask them to undo the release. auth1 needs nothing.
3. Do not raise `tokens.refresh_reuse_grace` to hide it: the window protects a thief too. 60 s is its limit.

### Suspected theft

1. Tell Security now, with the results of the third query.
2. The sessions concerned are revoked already. **Disruptive:** if Security wants an account's other
   sessions ended too, for each account:

   ```bash
   kubectl exec deployment/auth1 -c auth1 -- /auth1 sessions revoke-all --config /config/config.yaml --actor "$OPERATOR" --account <account id>
   ```

   [Access tokens already issued](README.md#access-tokens-outlive-a-revocation) stay valid offline until they expire.
3. If the tokens came from one client's storage or logs, all its users are at risk. Security decides
   whether everybody must sign in again: **disruptive and irreversible**, `--confirm all-accounts` in
   place of `--account`.
4. Block the attacker's network at the ingress.

## Verify

```promql
sum by (client) (increase(auth1_refresh_total{result="reuse"}[1h]))
```

It falls to its usual level within an hour of the correction. The share of `ok` for that client is as
before.

## Roll back

A revoked session cannot be restored: the person signs in again. Remove the ingress rule when Security
agrees.

## Escalate

- Security: whenever theft is possible, before you have proof.
- The client's owner: for a client bug.
- The auth1 owner: if every client is affected and no address differs, since the fault may be auth1's.

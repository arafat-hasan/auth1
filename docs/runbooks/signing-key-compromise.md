# Signing-key compromise

No alert starts this: someone reports that a private signing key left the secret manager, or a token
appears that auth1 did not issue.

## What it means

Whoever has the private key can make an access token for **any account with any role**, and every
service that checks tokens offline accepts it. auth1's own API and introspection also ask for a live
session, so a forged **user** token needs a real session id to pass there.

**A forged service token needs nothing else.** The same key signs the tokens of `POST /v1/oauth/token`, and
auth1 takes the caller and its scopes from the token. If `service_auth.mode` is `client_credentials` or
`both`, whoever has the key can call every operation of auth1 that takes a service token: read
identifiers, set roles, close accounts, reset MFA. Only step 4 ends that: revoking sessions does not. With `mesh`, auth1 accepts no service token.

Speed matters more than smoothness: the steps skip the usual wait, sign everybody out, and make some
services refuse good tokens for a few minutes.

## Confirm

1. Find out which key it was. The kid is in the token's header, and in the list:

   ```bash
   kubectl exec deployment/auth1 -c auth1 -- /auth1 keys list --config /config/config.yaml --actor "$OPERATOR"
   ```

2. Decide with Security whether it leaked. **If you cannot rule it out, go on:** the cost is that
   people sign in again.
3. Look for keys that were forced by somebody else, and note the results for the investigation:

   ```sql
   -- role: auth1_app
   SELECT at, actor_id, action, outcome, details
   FROM auth_audit
   WHERE action IN ('keys.force_activate', 'keys.list') AND at > now() - interval '30 days'
   ORDER BY at DESC;
   ```

4. If auth1 accepts service tokens, look for what was done with forged ones. Set the time to the earliest
   moment of the leak, and compare each caller with what that service says it did:

   ```sql
   -- role: auth1_app
   SELECT actor_id, action, outcome, count(*), min(at) AS first, max(at) AS last
   FROM auth_audit
   WHERE actor_kind = 'service' AND at > timestamptz '2026-12-31 11:00:00+00'
   GROUP BY 1, 2, 3
   ORDER BY 1, 4 DESC;
   ```

A key that is `next` and has never signed is dangerous too: it is already in the JWKS.

## Act

**Disruptive from step 3 on.** Do the steps in this order, without waiting between them other than
where it says so.

1. Make a new key, of the leaked key's algorithm, which every service accepts:

   ```bash
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out signing-new.pem
   ```

   For `RS256`: `-algorithm RSA -pkeyopt rsa_keygen_bits:3072`, and `alg: RS256` below.

2. In the Secret `auth1-signing`, add its PEM and make it `active`; set the leaked key to `retired`
   ([how](README.md#change-a-secret-or-the-configuration)). Keep the leaked key in the file for this
   one step, so that a key signs all the time.

   ```yaml
   keys:
     - alg: ES256
       state: retired
       private_key_file: signing-leaked.pem
     - alg: ES256
       state: active
       private_key_file: signing-new.pem
   ```

3. When the replicas log `"msg":"signing keyring changed"`, end the new key's wait. **Disruptive:** a
   service that cached the JWKS refuses new tokens until it fetches it again. `Auth1SigningKeyNotPromotable`
   may fire until this is done.

   ```bash
   kubectl exec deployment/auth1 -c auth1 -- /auth1 keys force-activate --config /config/config.yaml --actor "$OPERATOR" -- <new kid>
   ```

4. Within 30 s, `auth1 keys list` shows `LAST SIGNED` on the new key. Then remove the leaked key and its
   PEM from the Secret. **This is the step that ends the forgery:** the leaked key leaves the JWKS at
   the replicas' next read. auth1 refuses its tokens from then on; other services do when they fetch
   the JWKS again. Services that call auth1 with a service token are refused too, until they get a new one.
5. **Irreversible.** Sign everybody out. An attacker who read tokens or session ids keeps a way in
   otherwise, and sessions go on refreshing after step 4.

   ```bash
   kubectl exec deployment/auth1 -c auth1 -- /auth1 sessions revoke-all --config /config/config.yaml --actor "$OPERATOR" --confirm all-accounts
   ```

   It prints how many sessions it revoked. If it stops with an error, run it again: it goes on with
   the rest. With many accounts, use the [Job](README.md#run-an-operator-command).
6. Tell the owner of every service that checks tokens to **fetch the JWKS now**, or to restart. The
   answer is cacheable for 5 minutes, but a library may keep it longer. Until then that service accepts
   forged tokens.
7. Tell support that everybody must sign in again.
8. If auth1 accepts service tokens, run the query of Confirm, step 4 again, and have the owners of the
   accounts' services undo what no service admits to: roles, statuses, closures, MFA resets.
9. Find out how the key leaked before you store the next one in the same place. If the whole Secret
   store was read, everything in it leaked. Replace it in this order:

   | Secret | How |
   |---|---|
   | `auth1-db`, `auth1-migrator-db` | **First:** they open the database itself, the second one with every right on it. The DBA sets new passwords |
   | `auth1-amqp` | The broker's owner sets a new password |
   | The credentials of `delivery.direct`, if used | The mail server's or SMS gateway's owner |
   | `auth1-fields`, the keyring | [Field-key rotation](field-key-rotation.md) |
   | `auth1-fields`, `bidx.key` | With it and a copy of the database, one can test whether an address has an account. Changing it needs every replica stopped (TDD-01 §3.2): Security decides |
   | `auth1-pepper` | [Pepper rotation](pepper-rotation.md) |
   | `auth1-mac`: `mac.key`, `device.key` | A new `mac.key` **voids every recovery code** and the codes under way; a new `device.key` makes every device unknown. Security decides |

## Verify

- The JWKS has the new kid and not the leaked one, at the address the services use:

  ```bash
  curl -fsS https://<issuer host>/.well-known/jwks.json | jq -r '.keys[].kid'
  ```

- No session from before the revocation is live. The time this returns is later than the start of step 5:

  ```sql
  -- role: auth1_app
  SELECT min(created_at) AS oldest_live_session
  FROM sessions
  WHERE revoked_at IS NULL AND absolute_expires_at > now() AND idle_expires_at > now();
  ```

- People sign in: `sum by (result) (rate(auth1_sign_ins_total[5m]))` has `ok`.
- Every service that checks tokens confirms that it has the new JWKS.

## Roll back

Do not. The leaked key must never sign or be published again, in any environment, and revoked sessions
cannot be restored. If the new key does not work, repeat steps 1 to 4 with another new key.

If it proves a false alarm after step 2 and before step 4, set the old key back to `active` and the new
one to `retired`, and leave both in the file for 20 minutes.

## Escalate

- Security, at once and before step 1: they lead the investigation and decide what to tell users.
- The owner of each service that checks tokens, for step 6.
- The auth1 owner, if the leaked kid is still in the JWKS 3 minutes after step 4.

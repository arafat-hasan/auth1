# Signing-key compromise

No alert starts this: someone reports that a private signing key left the secret manager, or a token
appears that auth1 did not issue.

## What it means

Whoever has the private key can make an access token for **any account with any role**, and every
service that checks tokens offline accepts it. auth1's own API and introspection also ask for a live
session, so a forged token needs a real session id to pass there.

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

A key that is `next` and has never signed is dangerous too: it is already in the JWKS.

## Act

**Disruptive from step 3 on.** Do the steps in this order, without waiting between them other than
where it says so.

1. Make a new key:

   ```bash
   openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out signing-new.pem
   ```

2. In the Secret `auth1-signing`, add its PEM and make it `active`; set the leaked key to `retired`
   ([how](README.md#change-a-secret-or-the-configuration)). Keep the leaked key in the file for this
   one step, so that a key signs all the time.

   ```yaml
   keys:
     - alg: RS256
       state: retired
       private_key_file: signing-leaked.pem
     - alg: RS256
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
   the JWKS again.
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
8. Find out how the key leaked before you store the next one in the same place. If the whole Secret
   store was read, the [field key](field-key-rotation.md) and the [pepper](pepper-rotation.md) leaked too.

## Verify

- The JWKS has the new kid and not the leaked one, at the address the services use:

  ```bash
  curl -s https://<issuer host>/.well-known/jwks.json | jq -r '.keys[].kid'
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

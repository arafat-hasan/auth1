# Pepper rotation

A planned operation; no alert starts it. It needs no downtime, and takes months to finish.

## What it means

Password hashes are keyed with a pepper: a secret outside the database, so that a stolen copy of the
database alone cannot be attacked. Each hash records the id of its pepper in
`password_credentials.pepper_kid`. auth1 knows a password only while someone signs in with it, so a
hash moves to the new pepper **at its account's next successful sign-in**, and not before. No command
moves the rest.

**The danger:** without its pepper, a hash cannot be checked. Remove the old key while hashes use it,
and those people get `503` instead of a sign-in until it is back.

## Confirm

How many hashes use each key:

```sql
-- role: auth1_app
SELECT pepper_kid, count(*) FROM password_credentials GROUP BY pepper_kid ORDER BY pepper_kid;
```

The keyring in the cluster, without the keys:

```bash
kubectl get secret auth1-pepper -o json | jq -r '.data["keyring.yaml"] | @base64d' | grep -E 'id:|state:'
```

Every `pepper_kid` of the query must be in the keyring. If one is missing, those accounts cannot sign in
**now**: go to [Roll back](#roll-back). The logs then have `"msg":"stored password unusable"`, with the
`account_id` and the `pepper_kid`.

## Act

The steps change the Secret `auth1-pepper` ([how](README.md#change-a-secret-or-the-configuration)).
The example goes from key 1 to key 2; an id is a number that was never used before.

1. Make the key, 32 random bytes in base64:

   ```bash
   openssl rand -base64 32
   ```

2. Store the **old** key in the secret manager as a record of its own, with its id.
3. Add the new key as `verify`; the old one stays `active`:

   ```yaml
   keys:
     - id: 1
       key: <the old key>
       state: active
     - id: 2
       key: <the new key>
       state: verify
   ```

4. Check the new file with the [Job](README.md#run-an-operator-command):

   ```bash
   operator_job config check --config=/config/config.yaml
   ```

   Then wait until **every** replica has logged that it read key 2 as `verify` (put your own id in the
   pattern). A pod that started after the change logs nothing.

   ```bash
   kubectl logs -l app.kubernetes.io/component=server -c auth1 --prefix --since=10m --tail=-1 | grep '"msg":"keyring reloaded"' | grep pepper | grep 'verify 2[,)]'
   ```

5. Swap the states in one change: the new key `active`, the old one `verify`. Check and wait again
   as in step 4, now with `active 2[,)]` as the last pattern: the lines of step 4 are still there.
6. Leave both keys there. Count again after some weeks: the number under the old key falls as people
   sign in, and rarely reaches 0, because some accounts are never used again.
7. **Remove the old key only when the count under it is 0.** While it is above 0, keep the key as
   `verify`: it costs nothing.

If you must remove it before that, it is **disruptive** for each account still counted: its sign-in
answers `503` until its owner resets the password. Count them, warn support, and remove it
only with the agreement of the auth1 owner. A password reset stores the new hash under the active key.

If the pepper **leaked**, do steps 1 to 5 now. The leak alone gives no password away; with a copy of
the database it lets an attacker guess offline. Whether to make people reset their passwords is
Security's decision.

## Verify

- The query of [Confirm](#confirm) counts more under the new key after each sign-in.
- No log line since the change has `"msg":"stored password unusable"` or `"msg":"keyring reload failed"`. The second
  is written only once for a bad file, so this searches the whole log:

  ```bash
  kubectl logs -l app.kubernetes.io/component=server -c auth1 --prefix --tail=-1 | grep -E 'stored password unusable|keyring reload failed'
  ```

- `sum by (result) (rate(auth1_sign_ins_total{step="first_factor"}[5m]))` has `ok` as before.

## Roll back

- **Before step 5:** remove the new key. No hash uses it.
- **After step 5:** swap the states back, and **keep the new key as `verify`**: hashes already use it.
- **After a removal that was too early:** put the old key back as `verify`. The replicas read it within
  2 to 3 minutes and those people can sign in again. Nothing is lost while the key exists.

## Escalate

- The auth1 owner, if a `pepper_kid` in the database has no key anywhere: those accounts need a password reset.
- Security, if the pepper leaked.

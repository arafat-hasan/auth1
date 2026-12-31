# Pepper rotation

Alert: `Auth1PepperKeyringInvalid`. A rotation is a planned operation, which no alert starts. It needs no
downtime, and takes months to finish.

## What it means

Password hashes are keyed with a pepper: a secret outside the database, so that a stolen copy of the
database alone cannot be attacked. Each hash records the id of its pepper in
`password_credentials.pepper_kid`. auth1 knows a password only while someone signs in with it, so a
hash moves to the new pepper **at its account's next successful sign-in**, and not before. No command
moves the rest.

**The danger:** without its pepper, a hash cannot be checked. Remove the old key while hashes use it,
and those people get `503` instead of a sign-in until it is back.

`Auth1PepperKeyringInvalid` means that a replica could not read the keyring file, or found it invalid. Nothing
fails yet: the running replicas keep the last good keyring. But a change that was made is **not in use**, and a
replica that restarts **does not start**.

## Confirm

Which replicas cannot use the file:

```promql
max by (instance) (auth1_keyring_invalid{keyring="pepper"}) == 1
```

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

### `Auth1PepperKeyringInvalid`

1. Do not restart any replica: a new one would not start.
2. Find what is wrong. The [Job](README.md#run-an-operator-command) names the file and the fault, and
   `"msg":"keyring reload failed"` in the logs has the same `error`, written once for each bad file:

   ```bash
   operator_job config check --config=/config/config.yaml
   ```

3. Correct it, or put the last good keyring back, in the Secret `auth1-pepper`
   ([how](README.md#change-a-secret-or-the-configuration)). The usual causes: not exactly one `active` key;
   a state other than `active` and `verify`; an id used twice; a key that is not 32 bytes in base64.
   Do not drop a key to make the file valid: values may still need it.
4. The replicas read it again by themselves, within 2 to 3 minutes, and the alert ends. If a rotation was
   under way, the step that changed the file has **not** happened: repeat it.

### Rotate the pepper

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
- `Auth1PepperKeyringInvalid` does not fire: `max(auth1_keyring_invalid{keyring="pepper"})` is 0, 3 minutes after the
  last change.
- No log line since the change has `"msg":"stored password unusable"`:

  ```bash
  kubectl logs -l app.kubernetes.io/component=server -c auth1 --prefix --tail=-1 | grep -E 'stored password unusable'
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

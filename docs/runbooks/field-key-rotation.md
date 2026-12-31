# Field-key rotation

Alert: `Auth1FieldKeyringInvalid`. A rotation is a planned operation, which no alert starts. It needs no
downtime.

## What it means

auth1 encrypts names, identifiers, TOTP secrets and codes in the database with the `active` key of the
field keyring (`encryption.keyring_file`). Each value carries the id of its key. A rotation adds a key,
makes it the one that encrypts, rewrites every value under it, and only then removes the old one.

**The danger:** a value whose key is gone cannot be read. If the old key is removed too early, accounts
cannot sign in, get messages or pass their second factor until it is put back; if it is lost, their data
is lost. So:

- the new key must be active on **every** replica before the re-encryption starts;
- the old key goes only after a run that **succeeds and reports 0**;
- the old key is then kept outside the keyring for as long as a backup from before may be restored.

`Auth1FieldKeyringInvalid` means that a replica could not read the keyring file, or found it invalid. Nothing
fails yet: the running replicas keep the last good keyring. But a change that was made is **not in use**, and a
replica that restarts **does not start**.

## Confirm

Which replicas cannot use the file:

```promql
max by (instance) (auth1_keyring_invalid{keyring="fields"}) == 1
```

The keyring in the cluster, without the keys:

```bash
kubectl get secret auth1-fields -o json | jq -r '.data["keyring.yaml"] | @base64d' | grep -E 'id:|state:'
```

Exactly one key is `active`. Note its id and choose the next: a number from 1 to 65535 that was
**never used before**, in the backups either.

Check the keyring in the cluster before you start a rotation, with the
[Job](README.md#run-an-operator-command), and correct what it finds first:

```bash
operator_job config check --config=/config/config.yaml
```

## Act

### `Auth1FieldKeyringInvalid`

1. Do not restart any replica: a new one would not start.
2. Find what is wrong. The [Job](README.md#run-an-operator-command) names the file and the fault, and
   `"msg":"keyring reload failed"` in the logs has the same `error`, written once for each bad file:

   ```bash
   operator_job config check --config=/config/config.yaml
   ```

3. Correct it, or put the last good keyring back, in the Secret `auth1-fields`
   ([how](README.md#change-a-secret-or-the-configuration)). The usual causes: not exactly one `active` key;
   a state other than `active` and `decrypt`; an id used twice; a key that is not 32 bytes in base64.
   Do not drop a key to make the file valid: values may still need it.
4. The replicas read it again by themselves, within 2 to 3 minutes, and the alert ends. If a rotation was
   under way, the step that changed the file has **not** happened: repeat it.

### Rotate the key

The steps change the Secret `auth1-fields` ([how](README.md#change-a-secret-or-the-configuration)).
It also holds `bidx.key`: **leave that file as it is.** If the Secret leaked, `bidx.key` leaked with it, and
changing it is an operation of its own ([Signing-key compromise](signing-key-compromise.md#act), step 9). The example goes from key 1 to key 2.

1. Make the key, 32 random bytes in base64:

   ```bash
   openssl rand -base64 32
   ```

2. Store the **old** key in the secret manager as a record of its own, with its id and today's date.
3. Add the new key as `decrypt`; the old one stays `active`. Every replica must be able to read the
   new key before any writes with it.

   ```yaml
   keys:
     - id: 1
       key: <the old key>
       state: active
     - id: 2
       key: <the new key>
       state: decrypt
   ```

4. Run `config check` as in [Confirm](#confirm). Then wait until **every** replica has logged that it read
   key 2 as `decrypt` (put your own id in the pattern):

   ```bash
   kubectl logs -l app.kubernetes.io/component=server -c auth1 --prefix --since=10m --tail=-1 | grep '"msg":"keyring reloaded"' | grep fields | grep 'decrypt 2[,)]'
   ```

   Compare the pod names with `kubectl get pods -l app.kubernetes.io/component=server`. A pod that
   started after the change read the new file at its start and logs nothing.
5. Swap the states in one change: the new key `active`, the old one `decrypt`. Run `config check`, and wait
   until every replica has logged the **new** state. The lines of step 4 are still there, so look for `active 2`:

   ```bash
   kubectl logs -l app.kubernetes.io/component=server -c auth1 --prefix --since=10m --tail=-1 | grep '"msg":"keyring reloaded"' | grep fields | grep 'active 2[,)]'
   ```

   Do not go on before every pod is there: one that still writes with the old key can do so after step 7
   has said 0.
6. Re-encrypt. It runs beside traffic, locks nobody out and can be stopped and run again.

   ```bash
   kubectl exec deployment/auth1 -c auth1 -- /auth1 crypto reencrypt --config /config/config.yaml --actor "$OPERATOR" --key 2
   ```

   With many accounts, use the [Job](README.md#run-an-operator-command).
7. Run it again, until it says exactly `moved 0 values to key 2` and exits with 0.

   | It says | Do |
   |---|---|
   | `the field keyring this command reads has another active key` | The new keyring has not reached that pod. Wait, and repeat step 6 |
   | `INCOMPLETE, keep the old key: …` and `values are still under another key` | A replica still writes with the old key. Repeat step 5's check, then step 6 |
   | `INCOMPLETE, keep the old key: …` and `… could not be opened` | Values are under a key that is not in the keyring. **Do not remove any key.** Find the key of that time and add it as `decrypt`; else escalate |

8. **Disruptive if done early.** Only after step 7 said 0: remove the old key from the keyring. Keep the
   record of step 2 for as long as you keep a backup from before step 7
   ([Point-in-time restore](point-in-time-restore.md)).

If the key **leaked**, do the same without delay. The rotation protects what is written from now on and
new copies of the database; an attacker with an old copy and the old key can read that copy for ever.
Tell Security.

## Verify

- A run of step 6 after step 8 still says `moved 0 values`.
- `Auth1FieldKeyringInvalid` does not fire: `max(auth1_keyring_invalid{keyring="fields"})` is 0, 3 minutes after the
  last change.
- No request fails for want of a key: `sum(rate(http_server_request_duration_seconds_count{http_response_status_code=~"5.."}[5m]))`
  is where it was.
- The runs are in the audit log:

  ```sql
  -- role: auth1_app
  SELECT at, actor_id, outcome, details FROM auth_audit WHERE action = 'crypto.reencrypt' ORDER BY at DESC LIMIT 5;
  ```

## Roll back

- **Before step 5:** remove the new key again. Nothing uses it.
- **After step 5, before step 8:** swap the states back, wait for every replica, and run
  `auth1 crypto reencrypt` with `--key 1` until it says 0. Only then remove the new key.
- **After step 8:** put the old key back as `decrypt`. The replicas read it within 2 to 3 minutes.

## Escalate

- The auth1 owner, if values cannot be opened with every known key, or a run is still `INCOMPLETE` after every replica has the new keyring.
- Security, if the key leaked.

# Signing-key rotation

Alerts: `Auth1SigningKeyNotPromotable`, `Auth1SigningKeyringInvalid`, `Auth1NoSigningKey`.

If a private key may have leaked, stop here and use [Signing-key compromise](signing-key-compromise.md).

## What it means

auth1 signs access tokens with the one `active` key of the signing keyring and publishes its public
keys in the JWKS. Other services cache the JWKS, so a new key must be published for
`keys.min_publish_before_use` (15 minutes) before it signs; auth1 enforces that wait by itself.

| Alert | Meaning | Impact |
|---|---|---|
| `Auth1SigningKeyNotPromotable` | A key was made `active` before its wait was over | None: the previous key keeps signing, and the new one takes over when the wait ends. **Expected on a new database**, where it comes with `Auth1NoSigningKey` |
| `Auth1SigningKeyringInvalid` | The keyring file cannot be used | None yet: the last valid keyring stays in use. A replica that restarts **does not start** |
| `Auth1NoSigningKey` | A replica has no key that may sign, so it is not ready | On every replica: nobody can sign in or refresh |

## Confirm

```bash
kubectl exec deployment/auth1 -c auth1 -- /auth1 keys list --config /config/config.yaml --actor "$OPERATOR"
```

`STATE` is the state in the file, or `not in file`; `WAIT` is `waiting` or `over`, or `-` for a key that
no replica has published yet; the key that signs now has a `LAST SIGNED` of less than a minute ago. The database must be up: if `Auth1PostgresDown` fires
too, start with [PostgreSQL down](postgres-down.md).

```bash
kubectl logs -l app.kubernetes.io/component=server -c auth1 --prefix --since=10m --tail=-1 | grep -E 'signing key'
```

- `"msg":"signing key not promotable"`: `kid` waits, `signing_kid` signs meanwhile. An empty `signing_kid` means that no key signs.
- `"msg":"signing keyring invalid"`: `error` names the file and the entry.
- `"msg":"signing keyring sync failed"`: the database refused or did not answer.

If no replica runs, use the [Job](README.md#run-an-operator-command).

## Act

### `Auth1SigningKeyNotPromotable`

Do nothing: it clears within 30 s of `WAIT` becoming `over`. If `Auth1NoSigningKey` fires too, go to that section.

### `Auth1SigningKeyringInvalid`

1. Do not restart any replica: a new one would not start.
2. Correct what the log names, or put the last keyring back
   ([how](README.md#change-a-secret-or-the-configuration)). The usual causes: not exactly one `active`
   key; a PEM file named in the keyring and missing from the Secret; the same key twice; an RSA key
   under 3072 bits.
3. The replicas read it again by themselves. Go to [Verify](#verify).

### `Auth1NoSigningKey`

1. Read the keys (above). If the `active` key is `waiting`, no key that signed before is in the file.
2. On a **new database**, either wait, or end the wait. No service can have cached an older JWKS, so
   it is safe there.
3. On a **database in use**, the previous key was removed from the file too early. Put it back as
   `retired`: it signs again until the new key may. If it is lost, end the wait. **Disruptive:** a
   service refuses the new tokens until it fetches the JWKS again, up to its cache's lifetime.

```bash
kubectl exec deployment/auth1 -c auth1 -- /auth1 keys force-activate --config /config/config.yaml --actor "$OPERATOR" -- <kid>
```

Keep the `--`: a kid can start with a hyphen. Within 30 s each replica signs with it and is ready.

### Rotate a key (planned)

It takes about 40 minutes with the default times, nearly all of it waiting. Every step is a change of
the Secret `auth1-signing` ([how](README.md#change-a-secret-or-the-configuration)); nothing restarts.

1. Make the new key, and keep the file private. Its name must be new in the Secret.

   ```bash
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out signing-new.pem
   ```

   For a deployment on `RS256` (SDD D-12) use `-algorithm RSA -pkeyopt rsa_keygen_bits:3072`, and `alg: RS256`
   below. **To change the algorithm**, first make sure that every service that checks tokens accepts the new
   one: many have a fixed list, and refuse every token once the key is `active`.

2. Add the PEM to the Secret, and the key to `keyring.yaml` as `next`. Change nothing else.

   ```yaml
   keys:
     - alg: ES256
       state: active
       private_key_file: signing-old.pem
     - alg: ES256
       state: next
       private_key_file: signing-new.pem
   ```

3. Wait for `"msg":"signing keyring changed"` from every replica, then run `auth1 keys list`. The new
   key has a `PUBLISHED` time and is `waiting`.
4. Wait until its `WAIT` is `over`. **Do not shorten it with `force-activate`** in a planned rotation:
   services that cached the JWKS would refuse the new tokens.
5. Set the new key to `active` and the old one to `retired`, in one change. **Keep the old key in the
   file:** tokens signed with it are still valid.
6. Run `auth1 keys list` again until the new key has a `LAST SIGNED` time and the old one a `RETIRED`
   time. If the new key was made active too early, `Auth1SigningKeyNotPromotable` fires until its wait
   ends; that is expected.
7. Wait `tokens.access_ttl` + 5 minutes (20 minutes) from the `RETIRED` time. auth1 takes the old key
   out of the JWKS by itself then.
8. Check that the JWKS **has the new kid and not the old one** (below): an empty answer proves nothing. Then remove the old key and its PEM from the
   Secret. Destroy your copies of it.

## Verify

- `auth1 keys list` shows one `active` key, its `WAIT` `over`, with a `LAST SIGNED` within the last minute.
- The JWKS has the kids you expect:

  ```bash
  kubectl port-forward deployment/auth1 8080:8080
  ```

  ```bash
  curl -fsS http://localhost:8080/.well-known/jwks.json | jq -r '.keys[].kid'
  ```

- Both problems are 0 on every replica, and every replica has its keyring:

  ```promql
  max by (problem) (auth1_signing_key_problem)
  ```

  ```promql
  min(auth1_dependency_up{dependency="keyring"})
  ```

- Users sign in: `sum by (result) (rate(auth1_sign_ins_total[5m]))` has `ok`.

## Roll back

Until step 8, set the old key to `active` and the new one to `retired`. The old key has long been
published, so it signs again at the next read. Keep the new key in the file for the same 20 minutes,
for the tokens it signed.

After step 8, with the old key destroyed, there is no way back: rotate again to another new key.

`force-activate` cannot be undone, but changes nothing while its key is not `active` in the file.

## Escalate

- The auth1 owner, if no key signs 5 minutes after `force-activate`, or services refuse tokens whose kid is in the JWKS.
- The owners of the services that refuse tokens: they must fetch the JWKS again when they meet an unknown kid.
- Security, if a private key was ever outside the secret manager.

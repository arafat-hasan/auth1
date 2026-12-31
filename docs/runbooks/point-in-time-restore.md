# Point-in-time restore

No alert starts this. Use it when data was lost or damaged: a wrong statement, a failed disk, a failover
that lost transactions. The database team restores the cluster; this runbook is what auth1 needs around it.

## What it means

The database goes back to a moment T. Everything after T is gone, and some of it must not stay gone:

| Goes back to T | Consequence | Step |
|---|---|---|
| Sessions | Revoked sessions live again, and newer ones are unknown | 11 |
| Passwords, TOTP factors, recovery codes | **Old passwords and used recovery codes work again** | 11, 14 |
| Suspended, banned, closed and erased accounts, removed roles | **Access that was taken away is back**, and so is erased personal data | 13 |
| Values under an old field key | Cannot be read without that key | 6, 9 |
| Indexes under an old blind-index key | No account is found, and one address can be registered twice | 10 |
| Published signing keys | A key added since T waits again: nobody can sign in meanwhile | 8 |
| The outbox | Messages and events that were unsent at T are sent again, with the same ids | None |
| Account versions | **Consumers of events ignore new events** until an account passes the version they saw | 15 |

**You need:** a base backup from before T and every WAL segment from it to T (auth1 makes neither: the
database team does); and the old field keys and peppers since that backup. Copying the backup and
replaying the WAL takes most of the time.

**Disruptive:** auth1 is down from step 2 to step 12, and afterwards everybody signs in again.

## Confirm

1. Find T: the last moment when the data was right. The audit log and the logs of the wrong command help.
   Write it in UTC, with seconds. **Too late brings the damage back, too early loses more.** Restored too
   late, start again with an earlier T.
2. Is a restore needed? A few wrong rows are better repaired by the auth1 owner.
3. Agree on it with the auth1 owner and the database team before step 2.

## Act

Do the steps in order. Set the times of the example to yours.

1. Save what is there now. Take a copy or a last backup of the damaged cluster, if it can be read, and
   **keep it**: step 13 needs it, and it is your way back.
2. **Disruptive.** [Stop every replica](README.md#stop-and-start-every-replica), and pause what could start
   them. Nothing else needs to stop.
3. On the damaged cluster, with [the psql pod](README.md#query-the-database), list what services and
   operators changed since T, and save the result somewhere private. The audit log of the restored
   cluster will not have it.

   ```sql
   -- role: auth1_app
   SELECT at, action, actor_kind, actor_id, on_behalf, account_id, outcome, details
   FROM auth_audit
   WHERE at > timestamptz '2026-12-31 11:00:00+00'
     AND actor_kind IN ('service', 'operator')
     AND action NOT IN ('delivery.resolve', 'directory_batch_get', 'directory_search', 'directory_list', 'service_call_denied')
   ORDER BY at;
   ```

   What accounts did themselves, by kind:

   ```sql
   -- role: auth1_app
   SELECT action, outcome, count(*), count(DISTINCT account_id) AS accounts
   FROM auth_audit
   WHERE at > timestamptz '2026-12-31 11:00:00+00' AND actor_kind = 'account'
   GROUP BY 1, 2
   ORDER BY 3 DESC;
   ```

   If it cannot be read, use the operators' own record and those of the services that call auth1.
4. The database team restores to T, into a **new** cluster. For a server they run themselves:

   1. unpack the base backup into an empty data directory;
   2. set in its configuration, and create the empty file `recovery.signal` beside it:

      ```text
      restore_command = 'cp /archive/%f %p'
      recovery_target_time = '2026-12-31 11:00:00+00'
      recovery_target_action = 'promote'
      ```

   3. start it. It replays the WAL to T and opens for writing on a new timeline.

   A managed service has the same under "restore to a point in time".
5. Point auth1 at the new cluster: the DSNs in the Secrets `auth1-db` and `auth1-migrator-db`. The roles'
   passwords are those of T: if they changed since, the DBA sets them again. Then check, with a **new** psql pod,
   that recovery has ended and the last entry is just before T:

   ```sql
   -- role: auth1_app
   SELECT pg_is_in_recovery() AS in_recovery, max(at) AS last_entry, now() AS clock FROM auth_audit;
   ```

6. Put the old keys back, if any was replaced since the backup
   ([how](README.md#change-a-secret-or-the-configuration)). Keep the present `active` ones:
   - field keyring: each old key as `decrypt` ([Field-key rotation](field-key-rotation.md));
   - pepper keyring: each old key as `verify` ([Pepper rotation](pepper-rotation.md));
   - signing keyring: as it is now. **Never put a compromised key back.**
   - `bidx.key` and `mac.key`: as they are now.

   Which peppers the restored hashes need:

   ```sql
   -- role: auth1_app
   SELECT pepper_kid, count(*) FROM password_credentials GROUP BY pepper_kid ORDER BY pepper_kid;
   ```

7. Run the migrations: delete the last `auth1-migrate` Job and apply it again, with the image that the
   Deployment has. It checks the configuration first.

   ```bash
   kubectl delete job auth1-migrate --ignore-not-found && kubectl apply -f deploy/k8s/migrate-job.yaml && kubectl wait --for=condition=complete job/auth1-migrate --timeout=10m
   ```

   If the backup is more than two months old, this month's audit partition may be missing, and then every
   command below fails. Create it as in [Job stalled](job-stalled.md#act), step 1.

   No replica runs, so the next commands need the function `operator_job` of
   [Run an operator command](README.md#run-an-operator-command).
8. Check the signing keys:

   ```bash
   operator_job keys list --config=/config/config.yaml --actor="$OPERATOR"
   ```

   If the `active` key is not `over` in `WAIT`, no replica would become ready. It was in the JWKS before the
   restore, so services know it, and it is safe to end the wait:

   ```bash
   operator_job keys force-activate --config=/config/config.yaml --actor="$OPERATOR" -- <kid>
   ```

9. Only if the field key was rotated since the backup: re-encrypt under the active key, until it says
   `moved 0 values` and exits with 0.

   ```bash
   operator_job crypto reencrypt --config=/config/config.yaml --actor="$OPERATOR" --key=<active id>
   ```

   `INCOMPLETE` with values that `could not be opened` means that an old key is still missing: step 6.
10. Only if the blind-index key was replaced since the backup: rebuild the indexes **before any replica
    starts**. It refuses while any session of `auth1_app` is open, so delete the psql pod first.

    ```bash
    kubectl delete pod auth1-psql --ignore-not-found
    ```

    ```bash
    operator_job crypto rebuild-bidx --config=/config/config.yaml --actor="$OPERATOR"
    ```

11. **Irreversible.** Sign everybody out, before any replica starts. Otherwise sessions that were revoked
    after T work again.

    ```bash
    operator_job sessions revoke-all --config=/config/config.yaml --actor="$OPERATOR" --confirm=all-accounts
    ```

12. [Start the replicas](README.md#stop-and-start-every-replica). If you can, keep the public route closed at
    the ingress until step 13 is done: until then a banned person can sign in.
13. Repeat what step 3 listed, in this order, through the service API as the services do it. An account id
    that auth1 no longer knows was registered after T: leave it out.
    1. statuses (`account.set_status`: suspended and banned) and removed roles (`account.set_roles`);
    2. closed accounts (`account.close`), and then **every erasure** (`accounts.erase`). An account must be
       closed before it is erased. **Irreversible:** check each id twice.

       ```bash
       kubectl exec deployment/auth1 -c auth1 -- /auth1 accounts erase <account id> --confirm <account id> --config /config/config.yaml --actor "$OPERATOR"
       ```

    3. MFA resets, invitations, and changes of address by support: ask support, since the person may have
       to take part.
14. People who changed a password, or turned on MFA, after T have the old state again. If T was chosen
    because of an attack, Security decides whether those people must reset their passwords: the counts of
    step 3 say how many there are.
15. Tell the owners of the services that consume events: account versions went back, so a consumer that
    drops an event with a version it has already seen **ignores real changes**. They must read all accounts
    again from the directory (`listAccounts`, scope `directory:read`) and take its versions as they are, also
    where lower. Accounts registered after T no longer exist: their ids are unknown to auth1.
16. Announce that everybody must sign in again, and that whoever registered after T must register again.
17. Remove the old field keys from the keyring when step 9 has said 0. Keep the peppers as `verify` while
    hashes use them.

On the local stack there is no WAL archive, so no restore to a point in time.

## Verify

- `kubectl rollout status deployment/auth1` says that it is rolled out, and `/readyz` has `ok` for every check.
- A person who had an account before T signs in with a password. An old session does not refresh.
- An account from step 13 is as it should be. This lists the ones that are not active:

  ```sql
  -- role: auth1_app
  SELECT status, count(*), max(status_changed_at) AS last_change FROM accounts GROUP BY status ORDER BY status;
  ```

- No line has `"msg":"stored password unusable"` or `"msg":"job run failed"`.
- The outbox drains: `max by (destination) (auth1_outbox_age_seconds)` is near 0.
- The new cluster has backups and WAL archiving of its own. **Ask the database team:** a restored cluster often has neither.

## Roll back

- **Before step 12:** point the DSNs back at the damaged cluster, or restore again to another T. Nothing
  was written that users saw.
- **After step 12:** going back loses what happened since. Decide it with the auth1 owner.
- Keep the damaged cluster until the owner agrees that nothing more is needed from it. It holds personal
  data, erased accounts' too, so delete it then.

## Escalate

- The auth1 owner and the database team: before step 2, and whenever a step does not do what it says.
- Security: if an attack is why you restore.
- Whoever answers for privacy: personal data that was erased came back, until step 13 is done.

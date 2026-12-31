# Denied service calls

Alert: `Auth1ServiceCallsDenied`.

## What it means

A service called an operation of auth1 that it may not call, and got `403 CALLER_NOT_ALLOWED`. Nothing was
read or changed. Either a service was deployed without its scope, or something inside your network is
trying what it should not.

`caller` in the alert is a configured service, or `unknown`: a workload with a valid identity that is not
in `service_auth.callers`. `scope` is what the operation needs.

If the caller is the notification service and the scope `delivery:resolve`, **no message can be sent**:
act as for a critical alert.

## Confirm

```promql
sum by (caller, scope) (increase(auth1_service_calls_denied_total[1h])) > 0
```

The audit log has the real identity, also of an `unknown` caller:

```sql
-- role: auth1_app
SELECT actor_id AS caller, details->>'operation' AS operation, details->>'scope' AS scope,
       count(*), min(at) AS first, max(at) AS last
FROM auth_audit
WHERE action = 'service_call_denied' AND at > now() - interval '1 day'
GROUP BY 1, 2, 3
ORDER BY last DESC;
```

The log line `"msg":"service call denied"` has the `request_id` and the route, and no caller.

What each service may do now:

```bash
kubectl get configmap auth1-config -o json | jq -r '.data["config.yaml"]' | sed -n '/^ *callers:/,/^[^ ]/p'
```

## Act

1. Ask the owner of the calling service: **should it call this operation?** The identity names the
   namespace and the service account.
2. **Yes, and it is new or was changed.** Add the scope the operation needs to its entry in
   `service_auth.callers`, or an entry for it, and nothing more
   ([how](README.md#change-a-secret-or-the-configuration)). The scopes give access to accounts, so have the
   change reviewed as usual. The identity must match exactly.

   ```yaml
   service_auth:
     callers:
       - identity: spiffe://cluster.local/ns/example/sa/notification
         scopes: [delivery:resolve]
   ```

   Apply it, and check it with the [Job](README.md#run-an-operator-command), which reads what is applied now:

   ```bash
   operator_job config check --config=/config/config.yaml
   ```

   Only when it ends with `exit code 0`, restart:

   ```bash
   kubectl rollout restart deployment/auth1 && kubectl rollout status deployment/auth1
   ```

3. **Yes, and nothing changed on its side.** Someone removed the entry, or the service's identity
   changed. Compare the configuration with its history, and put it back.
4. **No, a mistake of that service.** Its owner corrects it. Do not add the scope to silence the alert.
5. **No, and nobody can explain it.** Treat it as an intrusion: tell Security, and leave the workload
   running for them unless they say otherwise. auth1 goes on refusing it.

## Verify

- `sum by (caller, scope) (increase(auth1_service_calls_denied_total[5m]))` is 0 for that caller.
- The caller's owner sees the call succeed.
- For the notification service: `max(auth1_outbox_age_seconds{destination="delivery"})` is near 0, and no
  row is parked; else go on with [Outbox backlog](outbox-backlog.md).

## Roll back

Take the scope out again and restart. If the replicas do not start after your change, put the
configuration back: `kubectl logs` of the new pod names the key that is wrong, and the old replicas go
on serving meanwhile.

## Escalate

- Security: an unknown identity, or a service that asks for a scope nobody planned.
- The calling service's owner: in every other case.

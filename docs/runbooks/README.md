# Runbooks

What to do when an alert fires, and the planned operations that need care. Each runbook has the same
parts: what it means, how to confirm it, what to do, how to verify, how to roll back, when to
escalate. This page holds what they share. TDD-08 §6 lists them, and
[deploy/prometheus](../../deploy/prometheus/README.md) has the alerts.

**In an incident:** find the alert below, open its runbook, and set the two variables of
[Set up](#set-up). A step marked **Irreversible** or **Disruptive** says so before the command: read
the whole step first.

| Alert | Severity | Runbook |
|---|---|---|
| `Auth1Down` | critical | [Service down](service-down.md) |
| `Auth1PostgresDown` | critical | [PostgreSQL down](postgres-down.md) |
| `Auth1NoSigningKey`, `Auth1SigningKeyringInvalid` | critical | [Signing-key rotation](signing-key-rotation.md) |
| `Auth1FieldKeyringInvalid` | critical | [Field-key rotation](field-key-rotation.md) |
| `Auth1PepperKeyringInvalid` | critical | [Pepper rotation](pepper-rotation.md) |
| `Auth1SigningKeyNotPromotable` | warning | [Signing-key rotation](signing-key-rotation.md) |
| `Auth1SLOBurnFast` | critical | [SLO burn](slo-burn.md) |
| `Auth1SLOBurnSlow` | warning | [SLO burn](slo-burn.md) |
| `Auth1DeliveryOutboxAge` | critical | [Outbox backlog](outbox-backlog.md) |
| `Auth1EventOutboxAge`, `Auth1OutboxParked` | warning | [Outbox backlog](outbox-backlog.md) |
| `Auth1RedisDown` | critical | [Redis down](redis-down.md) |
| `Auth1HashingSaturated` | critical | [Hashing saturated](hashing-saturated.md) |
| `Auth1SMSBudgetExhausted` | critical | [SMS budget](sms-budget.md) |
| `Auth1SMSBudgetLow` | warning | [SMS budget](sms-budget.md) |
| `Auth1ExpiryJobStalled` | critical | [Expiry job stalled](expiry-job-stalled.md) |
| `Auth1JobStalled`, `Auth1JobNeverSucceeded` | warning | [Job stalled](job-stalled.md) |
| `Auth1RefreshReuse` | warning | [Refresh-reuse spike](refresh-reuse.md) |
| `Auth1ServiceCallsDenied` | warning | [Denied service calls](denied-service-calls.md) |

Operations that no alert starts:

| When | Runbook |
|---|---|
| A signing key is due for replacement | [Signing-key rotation](signing-key-rotation.md) |
| A signing key may have leaked | [Signing-key compromise](signing-key-compromise.md) |
| A field-encryption key is due for replacement or may have leaked | [Field-key rotation](field-key-rotation.md) |
| A pepper is due for replacement or may have leaked | [Pepper rotation](pepper-rotation.md) |
| Data was lost or damaged | [Point-in-time restore](point-in-time-restore.md) |

## Set up

The commands are for the example manifests of [deploy/k8s](../../deploy/k8s/README.md): a Deployment
`auth1` with a container `auth1`, in the current namespace. Set your names if they differ. You need
`kubectl`, `curl`, `jq` 1.7 or later and `openssl`, and a shell that is bash or zsh.

```bash
kubectl config set-context --current --namespace=<namespace>
export OPERATOR='<your name>'
```

`OPERATOR` goes into the audit log with every operator command: use the name by which your
organisation knows you, 1 to 128 printable ASCII characters. The commands refuse an empty one.

| | Kubernetes | Local stack ([deploy/compose](../../deploy/compose/README.md)) |
|---|---|---|
| Configuration | ConfigMap `auth1-config`, at `/config/config.yaml` | `deploy/compose/auth1/config.yaml`, at `/etc/auth1/config.yaml` |
| Signing keyring | Secret `auth1-signing`, at `/secrets/signing` | `signing/` in `AUTH1_SECRETS_DIR` |
| Field keyring, blind-index key | Secret `auth1-fields`, at `/secrets/fields` | `fields/` in the same |
| Pepper keyring | Secret `auth1-pepper`, at `/secrets/pepper` | `pepper/` in the same |
| Metrics | Port 9090 of each pod, not on the Service | `http://localhost:9090/metrics` |

## Run an operator command

The image has no shell: run the binary itself, `/auth1`. In every runbook, `auth1 …` in the text
means one of these forms.

**A replica runs:**

```bash
kubectl exec deployment/auth1 -c auth1 -- /auth1 keys list --config /config/config.yaml --actor "$OPERATOR"
```

On the local stack:

```bash
docker compose -f deploy/compose/compose.yaml exec auth1 /auth1 keys list --config /etc/auth1/config.yaml --actor "$OPERATOR"
```

A command that takes minutes ends when the connection of `kubectl exec` does. Every one of them can be
run again; for a long one use the Job below.

**No replica runs**, or none starts: run the command as a Job with the Deployment's own image,
configuration and secrets. Define this function once in your shell:

```bash
operator_job() {
  local job='' state='' code='' tries=0
  kubectl delete job auth1-operator --ignore-not-found --cascade=foreground || return 1
  job=$(kubectl get deployment auth1 -o json) || return 1
  job=$(printf '%s' "$job" | jq --args '
    .spec.template.spec as $pod | {
      apiVersion: "batch/v1", kind: "Job",
      metadata: {name: "auth1-operator", labels: {"app.kubernetes.io/name": "auth1"}},
      spec: {backoffLimit: 0, template: {
        metadata: {labels: {"app.kubernetes.io/name": "auth1", "app.kubernetes.io/component": "operator"}},
        spec: ($pod | .restartPolicy = "Never" | del(.affinity)
          | .containers |= map(select(.name == "auth1")
              | .args = $ARGS.positional | del(.ports, .livenessProbe, .readinessProbe)))}}}' \
    -- "$@") || return 1
  printf '%s' "$job" | kubectl create -f - || return 1
  until kubectl logs --follow job/auth1-operator -c auth1 2>/dev/null; do
    tries=$((tries + 1))
    if [ "$tries" -ge 60 ]; then
      kubectl logs job/auth1-operator -c auth1
      echo 'FAILED: no output after 2 minutes. The Job is still there and may yet run'
      return 1
    fi
    sleep 2
  done
  while :; do
    sleep 1
    state=$(kubectl get pods -l job-name=auth1-operator -o jsonpath='{range .items[*]}{.status.phase}{" "}{.status.containerStatuses[?(@.name=="auth1")].state.terminated.exitCode}{end}') || continue
    code=${state#* }
    [ -n "$code" ] && break
    case "$state" in
      Pending*|Running*|Unknown*) ;;
      *) echo "FAILED: the pod ended without an exit code (${state:-no pod}). The command may have done a part"; return 1 ;;
    esac
  done
  echo "exit code $code"
  return "$code"
}
```

```bash
operator_job keys list --config=/config/config.yaml --actor="$OPERATOR"
```

It prints the command's output and its exit code, which it also returns. **Only the line `exit code 0` is
success:** without that line the command did not run, or did not finish. The function deletes the Job of
the previous command first, so copy an output you need. If it says `FAILED`, or prints nothing for a
minute, read `kubectl describe pods -l job-name=auth1-operator`.

On the local stack:

```bash
docker compose -f deploy/compose/compose.yaml run --rm --no-deps auth1 keys list --config /etc/auth1/config.yaml --actor "$OPERATOR"
```

## Query the database

Every query names its role in its first line. `auth1_app` is the service's role: its DSN is in the
Secret `auth1-db`. The queries only read, and this session is read-only, so that a slip changes
nothing. Where an operator command exists, use the command: it checks, and it writes the audit log.

```bash
kubectl apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata: { name: auth1-psql }
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext: { runAsNonRoot: true, runAsUser: 65532, seccompProfile: { type: RuntimeDefault } }
  containers:
    - name: psql
      image: postgres:18-alpine
      command: [sleep, "3600"]
      env:
        - { name: DSN, valueFrom: { secretKeyRef: { name: auth1-db, key: dsn } } }
        - { name: PGOPTIONS, value: "-c default_transaction_read_only=on" }
        - { name: PGSSLROOTCERT, value: system }
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
EOF
```

```bash
kubectl wait --for=condition=Ready pod/auth1-psql && kubectl exec -it auth1-psql -c psql -- sh -c 'psql "$DSN"'
```

`PGSSLROOTCERT=system` trusts the public authorities, whose certificates the `alpine` image has and the
plain `postgres:18` lacks. With a private authority, mount its certificate as the service does and name
that file.

On the local stack:

```bash
docker compose -f deploy/compose/compose.yaml exec -e PGPASSWORD=auth1_app -e PGOPTIONS='-c default_transaction_read_only=on' postgres psql -h 127.0.0.1 -U auth1_app -d auth1
```

When you have finished, leave psql with `\q` and delete the pod. An open session makes
`auth1 crypto rebuild-bidx` refuse to run.

```bash
kubectl delete pod auth1-psql
```

An account id, or an outbox row's `subject`, identifies a person: keep query results out of public
channels.

## Read the logs

One JSON object per line. The lowest level written is `INFO`.

```bash
kubectl logs -l app.kubernetes.io/component=server -c auth1 --prefix --since=1h --tail=-1 | grep -E '"level":"(WARN|ERROR)"'
```

`--prefix` names the pod of each line, and `--tail=-1` matters: with a label, `kubectl` shows only the
last 10 lines by default. For a container that has restarted, add `--previous` and name the pod in
place of the label. On the local stack:

```bash
docker compose -f deploy/compose/compose.yaml logs auth1 --no-log-prefix --since 1h
```

The logs never hold an identifier, a code, a token or a key. An answer's `request_id` finds its lines.

## Read the metrics and the health

Use Prometheus for the expressions in the runbooks. Without it, read one pod's values directly:

```bash
kubectl get pods -l app.kubernetes.io/component=server
```

```bash
kubectl port-forward pod/<pod> 8080:8080 9090:9090
```

Leave that running, and in another terminal:

```bash
curl -s http://localhost:8080/readyz | jq .
```

```bash
curl -s http://localhost:9090/metrics | grep '^auth1_'
```

`/readyz` lists every check: `postgres` and `keyring` are critical, and without them the replica gets no
traffic; `redis` and `broker` are not. A gauge read from a dependency can be 15 s old.

## Change a secret or the configuration

Change it where your deployment keeps it: in your secret manager, or in the repository that is applied
to the cluster. A change made in the cluster alone is overwritten by the next deployment. To see what
the cluster has now, for a keyring:

```bash
kubectl get secret auth1-signing -o json | jq -r '.data["keyring.yaml"] | @base64d'
```

That prints private material: field keys and peppers are inside the file itself. Run it only where
nobody else can read the screen or its history.

| What changed | How it reaches the replicas |
|---|---|
| The signing, field and pepper keyrings, and the signing PEM files | By themselves: Kubernetes updates the mounted files, usually within 2 minutes, and each replica reads them again every 30 s |
| The configuration, the DSN, the broker's URL, `mac.key`, `device.key`, `bidx.key` | Only at a start: `kubectl rollout restart deployment/auth1` |

**Do not replace `mac.key` or `bidx.key` as you would a keyring.** A new `mac.key` voids every
recovery code, and a new `bidx.key` finds no account until the indexes are rebuilt with every replica
stopped (TDD-01 §3.2, §3.3).

**Check after you apply, before anything restarts.** With an invalid keyring the running
replicas keep the last good one, and the next pod that starts fails. `Auth1SigningKeyringInvalid`,
`Auth1FieldKeyringInvalid` or `Auth1PepperKeyringInvalid` fires once a replica has read it, up to 3 minutes
after the change. `auth1 config check` tells you sooner: it checks the whole configuration with its key
files, and changes nothing. Run it as the [Job](#run-an-operator-command), whose new pod mounts what the
cluster has now:

```bash
operator_job config check --config=/config/config.yaml
```

If it fails, put the last good version back at once. With `kubectl exec` the same command reads the files
that the old pod has mounted, which are the **old** ones for up to 2 minutes, and says `configuration OK`
of them.

Then see that the replicas have read a new keyring:

```bash
kubectl logs -l app.kubernetes.io/component=server -c auth1 --prefix --since=10m --tail=-1 | grep -E 'keyring (reloaded|reload failed|changed|invalid)'
```

For the field and pepper keyrings, `"msg":"keyring reload failed"` is written **once for each bad file**,
not again while it stays bad: a search of the last hour misses a file that broke yesterday. The metric
`auth1_keyring_invalid` is 1 for as long as it is bad. `"msg":"keyring reloaded"` shows the ids and states
it read, as in `keyring(decrypt 1, active 2)`.

## Stop and start every replica

**Disruptive:** nobody can sign in, refresh or register while no replica runs, and nothing is
delivered. Access tokens already issued still work where they are checked offline.

```bash
kubectl get deployment auth1 -o jsonpath='{.spec.replicas}{"\n"}'
```

Note the number. If an autoscaler or a GitOps controller manages the Deployment, pause it first, or it
starts the replicas again.

```bash
kubectl scale deployment/auth1 --replicas=0 && kubectl wait --for=delete pod -l app.kubernetes.io/component=server --timeout=90s
```

To start them again, with the number you noted:

```bash
kubectl scale deployment/auth1 --replicas=2 && kubectl rollout status deployment/auth1
```

On the local stack: `docker compose -f deploy/compose/compose.yaml stop auth1`, and `up --detach --wait`
to start.

## Access tokens outlive a revocation

A revoked session gets no new token, and introspection and auth1's own API refuse its access token at
once. A service that checks tokens **offline**, against the JWKS, accepts one already issued until it
expires: at most `tokens.access_ttl` (15 minutes). Only removing the signing key ends it sooner
([Signing-key compromise](signing-key-compromise.md)).

## Escalate

Fill this in for your deployment, and keep it in your own systems:

- **The auth1 owner:** a suspected bug, a step here that does not do what it says, a restore.
- **Security:** anything that suggests a leak or an attack: a key, a database copy, refresh reuse, denied calls, toll fraud.
- **The platform or database team:** the cluster, PostgreSQL, Redis, RabbitMQ, the secret manager.
- **The notification service's owner:** messages that it refuses or loses.

Say when it started, which alert, what you ran and its output. Leave out secrets, tokens and
identifiers.

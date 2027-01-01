# Service down

Alert: `Auth1Down`.

## What it means

Prometheus has scraped no replica for 2 minutes. Either **no replica runs**, and then nobody can sign in,
refresh or register, or **only the scrape is broken**, and then every other alert of auth1 is blind.

Access tokens already issued work where they are checked offline, for up to `tokens.access_ttl`
(15 minutes). After that people are signed out in practice.

## Confirm

```bash
kubectl get deployment auth1 && kubectl get pods -l app.kubernetes.io/component=server -o wide
```

| You see | Go to |
|---|---|
| Pods `Running` and ready | [Only the scrape is broken](#only-the-scrape-is-broken) |
| `Running`, not ready | [Not ready](#not-ready) |
| `CrashLoopBackOff`, `Error` | [It does not start](#it-does-not-start) |
| `ImagePullBackOff`, `CreateContainerConfigError`, `Pending`, `ContainerCreating` | [Kubernetes cannot run it](#kubernetes-cannot-run-it) |
| No pods, `0/0` | [Stopped on purpose](#stopped-on-purpose) |

Did a release start it? `kubectl rollout history deployment/auth1`. If so, [roll it back](#roll-back)
first and look for the cause afterwards.

## Act

### It does not start

1. The last lines say why:

   ```bash
   kubectl logs <pod> -c auth1 --previous --tail=20
   ```

2. Go by what it says:

   | It says | Do |
   |---|---|
   | `configuration has … problem(s):` and a list | Each line names a key and what is wrong. Correct the ConfigMap or the Secret ([how](README.md#change-a-secret-or-the-configuration)) |
   | A line about `keys.keyring_file`, `encryption.keyring_file` or `passwords.pepper_keyring_file` | An invalid keyring. The replicas that ran before kept the last good one, so the change may be days old. Put the last good keyring back |
   | `AUTH1_…: no configuration key has this environment variable` | Something sets it. A Service named `auth1` does, if `enableServiceLinks` is not `false` |
   | Nothing, and `kubectl describe pod` says `OOMKilled` | The memory limit is too small for `passwords.argon2.max_concurrent` × `passwords.argon2.memory`, or `GOMEMLIMIT` is missing or too near it ([Sizes](../../deploy/k8s/README.md#sizes)) |

3. Test a correction without starting the service, with the [Job](README.md#run-an-operator-command):

   ```bash
   operator_job config check --config=/config/config.yaml
   ```

4. The pods start again by themselves; `kubectl rollout restart deployment/auth1` saves the wait.

### Not ready

`/readyz` says which check fails ([how](README.md#read-the-metrics-and-the-health)), and so does
`"msg":"readiness check failing"` in the logs:

- `postgres`: [PostgreSQL down](postgres-down.md);
- `keyring`: [Signing-key rotation](signing-key-rotation.md). On a new database the first 15 minutes are expected;
- `draining`: the pod is stopping.

A replica that is not ready still answers a scrape, so look at the scrape too.

### Kubernetes cannot run it

`kubectl describe pod <pod>` ends with the events: an image that cannot be pulled, a Secret or ConfigMap that
does not exist, no node with room. The platform team can correct these; a missing Secret comes from your
secret manager.

### Stopped on purpose

Somebody scaled it to 0, for a [restore](point-in-time-restore.md) or a change of the blind-index key.
**Ask before you start it:** starting too early can damage that work. If nobody knows, start it:

```bash
kubectl scale deployment/auth1 --replicas=2 && kubectl rollout status deployment/auth1
```

### Only the scrape is broken

1. Check that the metrics answer:

   ```bash
   kubectl port-forward deployment/auth1 9090:9090
   ```

   ```bash
   curl -s http://localhost:9090/metrics | grep '^auth1_dependency_up'
   ```

2. They do: the fault is in Prometheus: its targets page, a network policy, a changed label or port. The
   metrics port is `telemetry.metrics_listen`, and the Service does not expose it.
3. Until it is mended, no alert of auth1 works. Tell whoever is on call, and look at `/readyz` by hand.

On the local stack: `docker compose -f deploy/compose/compose.yaml ps --all`, then `logs auth1`.

## Verify

- `kubectl rollout status deployment/auth1` says that it is rolled out.
- `count(auth1_dependency_up{dependency="postgres"})` is the number of replicas.
- `/readyz` has `ok` for every check, `redis` and `broker` included.
- A sign-in works.
- Read the other alerts again: they were silent during the outage.

## Roll back

```bash
kubectl rollout undo deployment/auth1 && kubectl rollout status deployment/auth1
```

It puts back the image and the Deployment, **not** the ConfigMap, the Secrets or the database schema. Put a
changed configuration back at its source. If the release ran a migration, ask the auth1 owner whether the
version before works with the new schema.

## Escalate

- The auth1 owner: no replica is ready after 15 minutes, or the log's last line makes no sense to you.
- The platform team: anything under "Kubernetes cannot run it", or the scrape.

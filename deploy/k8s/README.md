# Example Kubernetes manifests

A starting point, not a finished deployment: every host, client, image and secret is a placeholder.
`make check-k8s` validates the schemas; `go test ./test/deploy` checks that the manifests agree with
the configuration they mount.

| File | |
|---|---|
| `configmap.yaml` | The configuration and the password deny-list |
| `secrets.example.yaml` | The shape of the secrets. `config check` refuses the placeholder keys, not the DSNs or the broker's URL; create the real ones with your secret manager |
| `serviceaccount.yaml` | The workload identity |
| `migrate-job.yaml` | `config check`, then `migrate up` as `auth1_migrator` |
| `deployment.yaml`, `service.yaml`, `pdb.yaml` | The service |

auth1 needs PostgreSQL 18, Redis and RabbitMQ, which these files do not run: set their hosts in
`configmap.yaml` (`redis.address`) and in the `auth1-db`, `auth1-migrator-db` and `auth1-amqp` secrets.

## The image

The manifests name `registry.example.com/auth1:1.0.0`, since you may keep your own copy. The published image is
`ghcr.io/arafat-hasan/auth1`. Name it by its digest in `deployment.yaml` and `migrate-job.yaml`, so that
the pods run what you checked. Each release's notes have the digest, and the command that verifies who built it:

```yaml
image: ghcr.io/arafat-hasan/auth1@sha256:<the digest in the release's notes>
```

It is for `linux/amd64` nodes: for others, build it with `make image`. A copy made with
`skopeo copy --preserve-digests` keeps the digest.

## Order

1. Once per database, a DBA creates the roles: [deploy/postgres](../postgres/README.md).
2. Create the secrets, then apply `serviceaccount.yaml` and `configmap.yaml`.
3. Before each release, delete the last `auth1-migrate` Job, set the new image in `migrate-job.yaml`,
   apply it and wait for it to complete.
4. Apply `deployment.yaml`, `service.yaml` and `pdb.yaml`.
5. Once the pods are ready, read `/readyz` and check that `redis` and `broker` are `ok`. A pod is ready
   without them: with a wrong Redis host, or a Redis without TLS (`redis.tls`), no per-IP limit applies, and with a wrong broker URL the events
   wait in the outbox.

On a new database the first deployment takes 15 minutes to become ready: the first signing key is
published for `keys.min_publish_before_use` before it signs.

## Sizes

- **Memory:** `GOMEMLIMIT` is 256 MiB + `passwords.argon2.max_concurrent` × `memory`. The container's request and
  limit are `GOMEMLIMIT` + `memory` + 64 MiB. Change all of them together. Without `GOMEMLIMIT`, or with one near
  the container's limit, the garbage of finished hashes gets the pod killed.
- **PostgreSQL connections:** each replica opens at most `database.max_conns` + 3: the pool, the
  readiness probe's own connection, the relay's `LISTEN` and the job leader's lock. During a rollout
  the two new pods can run while both old ones are still stopping (Kubernetes does not count a stopping
  pod in `maxSurge`), so allow for 4 × 23 = 92 with these files, plus the migration Job's.
- **Grace period:** auth1 stops within 25 s of SIGTERM (5 s failing `/readyz`, 15 s for the requests
  in flight, 5 s for telemetry). A `preStop` delay, or a mesh sidecar that must outlive auth1, adds to
  the 30 s.

## Keep

- **The sidecar in `http.trusted_proxies`.** It hands auth1 the ingress's requests too. Left out, every
  user has its address, and the per-IP limits apply to all of them together.
- **Whole-directory secret mounts.** A `subPath` mount is never updated, so a rotated keyring would not
  reach the pod.
- **`enableServiceLinks: false`.** Otherwise the Service named `auth1` adds variables such as
  `AUTH1_PORT` to the pods, which auth1 reads as configuration and refuses.
- **Port 9090 inside the cluster.** The Service does not expose the metrics.

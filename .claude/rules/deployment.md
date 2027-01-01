---
paths:
  - "Dockerfile"
  - ".dockerignore"
  - ".github/dependabot.yml"
  - "deploy/{compose,k8s}/**"
  - "test/deploy/**"
---

# Deployment

## Deployment (TDD-08 §8, WP-84)

- the root `Dockerfile` copies only `cmd`, `internal` and `migrations`, and `.dockerignore` is an
  allow-list: a new top-level directory the binary needs goes in both.
- Base and stack images are pinned by tag and digest, each written out after `image:` (Dependabot cannot
  update one behind a YAML anchor); a new `go.mod`, Dockerfile or compose file with one goes in
  `.github/dependabot.yml` (`TestDependabotCovers`).
- `deploy/compose` (its README has the variables) runs auth1 as `auth1_app` after `roles` and `migrate`;
  `ready` is healthy when `/readyz` is, since the auth1 image has nothing to probe with, so `up --wait`
  waits for auth1.
- `AUTH1_SECRETS_DIR` mounts another directory as `/secrets`, whose keyrings can be replaced while the stack
  runs.
- `deploy/compose/notification` is the fake notification service (standard library only, own image): `GET
  :8025/messages?to=` answers as `/dev/messages` does.
- Any peer on a Docker network is a trusted proxy and sidecar there, so a test picks its client IP with
  `X-Forwarded-For` and its service identity with `X-Forwarded-Client-Cert: URI=…` (add the caller to
  `deploy/compose/auth1/config.yaml`).
- `test/deploy` holds `deploy/k8s` to the configuration it mounts (`GOMEMLIMIT` and memory from `passwords.argon2`, grace
  period, every secret file mounted, no `subPath`, service links off): a new secret file in the
  configuration needs its Secret and mount in both pods.

---
paths:
  - "Dockerfile"
  - ".dockerignore"
  - ".github/dependabot.yml"
  - "deploy/{compose,k8s}/**"
  - "test/deploy/**"
  - "scripts/release-*.sh"
  - ".github/workflows/release.yml"
  - "CHANGELOG.md"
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

## Releases (TDD-08 §10.2, WP-93)

- **Never create or push a tag, or publish an image or a release, unless the user asks for that very step.** A `v*`
  tag starts `release.yml`, which publishes.
- `release-check.sh` wants the heading `## X.Y.Z`, with nothing after it, and a text under it. `release-notes.sh`
  turns the changelog's relative links into links at the tag, so write them as paths from the root.
- `release.yml` cannot run without a tag. What it does to the image is in `scripts/`, which `make check-release`
  runs against a registry of its own; `test/deploy/release_test.go` holds the rights of its jobs.
- Actions in `release.yml` and in the workflows it calls are pinned by commit, with the version as a comment, which
  Dependabot updates too.
- A new BuildKit in `release-image.sh` may change the digest of an old commit's image: say so in the changelog.

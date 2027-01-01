---
paths:
  - "test/load/**"
---

# Load tests

## Load (TDD-08 §9, TDD-03 §1.3, WP-91)

- `test/load` is a Go command (`run`, `hash`) that owns a compose project, the k6 scripts in `k6/` and the
  additions to `deploy/compose` in `stack/`; its README has the method and the commands.
- **Ask the user before a measuring session**: it needs the whole machine for a long time. `make load-smoke` and
  runs of a few seconds are fine.
- A figure from a laptop, a CI runner or any arm64 CPU closes nothing: not O-3, not a default, not a latency.
  Never tune below the floors, which `checkArgon2` holds to because auth1 in `development` does not.
- The defaults are read from `deploy/k8s` (`readDeployment`), and `TestStackConfig` holds the rest of the
  configuration to auth1's defaults: raise no limit there, give requests more addresses or accounts.
- A latency limit is in `k6/lib.js` and must be the one of SDD §5.
- Sessions are seeded again for every k6 run, since only its virtual users knew the newest tokens. They are shared
  out by `vu.idInTest`, which counts over all scenarios, so the seed is for the virtual users of every flow.
- A sign-in has a cookie jar of its own: with the virtual user's, it would carry the last refresh cookie and end that
  session (`replaced`), which is other work than a new browser's sign-in.
- In k6's summary export, `true` beside a threshold means that it was crossed, and a submetric is there only when a
  threshold names it; hence the ones that always hold (`max>=0`).
- Seeded accounts share one hash, with the parameters under test; more hashes than sign-ins fail a run.
- An overload multiplies the sign-ins alone. Multiplying refreshes too fills the database pool first, and then the
  `503`s are not the hashing slots'.
- A run fails on what the scripts cannot see too (`judge`): a replica that died, `grace` or `reuse`, a rate limit met or
  skipped. A new check goes there, with its case in `TestJudge`.
- `deployment.size` repeats the memory rule of TDD-08 §8 for other slots and hashes; `TestReadDeployment` holds it to the
  manifest, and `test/deploy` the manifest to the configuration. Change all three together.

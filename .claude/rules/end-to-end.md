---
paths:
  - "test/e2e/**"
  - "deploy/compose/**"
---

# End-to-end suite

## End to end (TDD-08 §9)

- `test/e2e` (build tag `e2e`; `trace_test.go` has none) runs each case T-n of SDD §15 as one `TestT<n>…`
  against the built image: `TestMain` brings up `deploy/compose` with `stack/compose.yaml` on free ports,
  four auth1 services on one database: `s.a`, `s.b` (a replica; hold `s.replicaB` to restart it or need it
  up), `s.policy` (the other setting of cases with two, `policyConfig`) and `s.small` (one hashing slot).
- `AUTH1_E2E_PROJECT=<name> AUTH1_E2E_KEEP=1` keeps the stack between runs; take it down after changing
  `stack/`.
- The cases run in a second process of the test binary (`runCases`), so that `run` saves the logs and takes
  the stack down after a panic, a timeout or Ctrl-C too; a run of no case fails.
- A new case in the SDD table fails `make test` until it has its test.
- `newClient(t)` checks every exchange against the contract and sends each request from an address of its
  own, so per-IP limits keep their defaults; back-date rows (`ageSends`, `exec`) instead of sleeping, wait
  with `eventually`.
- T-9 looks for every string a client sent or got (`vault`) but the fields named in `public`: a new public
  field of an answer goes there, a secret needs nothing.
- The fake service's `GET /requests` has the delivery requests as they arrived.

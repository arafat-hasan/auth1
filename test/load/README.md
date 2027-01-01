# Load test

Measures whether auth1 holds the latencies of SDD §5 at the target load, and how long one Argon2id hash
takes, so that the parameters of TDD-03 §1.3 and the number of replicas can be chosen (SDD O-3).

**No result has been recorded yet.** The defaults of `passwords.argon2` are provisional until this has run on a
machine like production's.

| Flow | Requests a second | p95 under |
|---|---|---|
| Sign-in with a password | 20 | 500 ms |
| Refresh | 200 | 300 ms |
| JWKS | 200 | 200 ms |

All at once, for the whole deployment: 2 replicas with the limits of [deploy/k8s](../../deploy/k8s/deployment.yaml)
(2 CPU, 640 MiB, `GOMEMLIMIT` 512 MiB).

| Command | What it does |
|---|---|
| `make load` | Starts a stack, seeds it, runs k6, writes the results and removes the stack. About 20 minutes |
| `make load-hash` | Times single hashes by memory, iterations and hashes at once. About 15 minutes |
| `make load-smoke` | The same scripts for a few seconds at a few requests a second: the answers are judged, no latency. Then a few hashes. In CI |

`LOAD_ARGS` passes flags: `make load LOAD_ARGS='-runs 3 -lose 1'`. `go run ./test/load run -h` and
`go run ./test/load hash -h` list them. The results are `report.md` and `results.json` in `logs/load/<time>`, beside
k6's own output for each run.

## To get the real figures

### The machine

- **A CPU of production's kind**, the same instance family if it is a cloud's, and amd64 if production is:
  `golang.org/x/crypto/argon2` has assembly for amd64 and none for arm64.
- **At least 8 CPUs**: 4 for the replicas, 2 for the databases, 2 for k6. With fewer than 6 they share CPUs, and the
  report says so. 16 GiB of memory.
- Linux, with Docker Engine (not Docker Desktop, which adds a virtual machine), a current Compose plugin (v2.24 or later), Go
  as in `go.mod`, `make` and `git`. The user must be able to run `docker`.
- Nothing else running. No burstable instance type, whose CPU slows down when its credits are spent. The CPU governor on
  `performance` where there is one.

Two CPUs may be the two threads of one core. `lscpu -e` shows the cores, and the report has the siblings of CPU 0. A
pod's "2 CPU" are threads in a cluster too, so the two of one core are the honest pair: give the sets by hand when the
numbering puts siblings apart. Here CPU 0 and 4 are a core, as are 1 and 5, 2 and 6, 3 and 7:

```bash
make load LOAD_ARGS='-auth1-cpuset 0,4,1,5 -infra-cpuset 2,6 -k6-cpuset 3,7'
```

### The commands, in order

From a clean checkout of the commit to measure. Each command waits for the one before.

1. That everything works here:

   ```bash
   make load-smoke
   ```

2. One hash. Look for the strongest parameters with a median of 100 to 250 ms and, at the intended number of hashes at
   once, still enough hashes a second: 10 for each replica, 20 for the one that is left when the other is lost.

   ```bash
   make load-hash
   ```

3. The target, as deployed:

   ```bash
   make load
   ```

4. Other slots. The pod gets the memory limits that TDD-08 §8 has for them, unless `-pod-memory` or `-go-memory` says
   otherwise.

   ```bash
   make load LOAD_ARGS='-max-concurrent 2'
   ```

   ```bash
   make load LOAD_ARGS='-max-concurrent 1'
   ```

   ```bash
   make load LOAD_ARGS='-max-concurrent 3'
   ```

   Other hash parameters go the same way: `-memory 96MiB -iterations 2`.

5. With the values chosen (added to each command below), one replica lost:

   ```bash
   make load LOAD_ARGS='-lose 1'
   ```

6. The breaking point, of everything together and of sign-in alone. It goes up until a step fails:

   ```bash
   make load LOAD_ARGS='-steps 1,1.25,1.5,1.75,2,2.5,3 -runs 3'
   ```

   ```bash
   make load LOAD_ARGS='-flow signin -steps 1,1.25,1.5,1.75,2,2.5,3 -runs 3'
   ```

7. Overload, with about three times the sign-ins that step 6 showed to be the most:

   ```bash
   make load LOAD_ARGS='-overload -steps 6 -runs 3'
   ```

Keep each `report.md` and `results.json`. What is chosen goes into SDD D-7 and O-3, TDD-03 §1.3, `internal/config`,
`config.example.yaml` and `deploy/k8s` together. If no parameters at or above the floors (19 MiB, 2 iterations) hold
both the time of a hash and the latency, add CPU or replicas; a weaker hash is not the way out.

## The method

**The stack** is `deploy/compose` with [stack/compose.yaml](stack/compose.yaml), under a project name of its own; it can
run beside another. The replicas have a pod's CPU and memory limits and its `GOMEMLIMIT`, without swap. auth1, its
databases and k6 have CPUs of their own. The [configuration](stack/config.yaml) is auth1's defaults with
`passwords.argon2` and `max_conns` of `deploy/k8s`, rate limits included.

**The load** starts requests at a fixed rate, however slow the answers are (`constant-arrival-rate`), so a slow server
cannot lower its own load. A run fails when

- a p95 is over its limit;
- an answer is wrong: anything but the tokens or keys asked for, so also a fast `429` or `503`;
- an iteration was dropped, because k6 had no virtual user free, or too few requests were sent;
- a replica stopped, started again or was killed for memory;
- a sign-in cost more than one hash, a rotated refresh token was sent again, or a rate limit was met or skipped.

**Seeding** goes through auth1's own repositories. The hash of the password has the parameters under test, or each
sign-in would hash twice. Each virtual user has sessions of its own, and keeps the newest token of each; every run gets
new ones. A sign-in comes from a new browser, without a refresh cookie, so it ends no session.

**Limits.** Each request has a client address of its own, in `X-Forwarded-For`, and the sign-ins go through 2000
accounts. The per-IP limits are therefore checked, in Redis, and not met.

**Runs.** A warm-up at the same rates comes first and is discarded. Then each step is measured several times, and the
report gives the median with the lowest and the highest. If these are far apart, the machine was not quiet.

**One replica lost** (`-lose 1`): a replica is killed after the warm-up and the rest take the whole load. The seconds
until a load balancer notices are not measured: they depend on the readiness probe, not on auth1.

**Overload** (`-overload`): the sign-ins are multiplied by the step, the other flows keep their rates. A sign-in may be
answered `503` with `Retry-After` within `queue_timeout` and a second. Refreshes and the JWKS must still be answered
rightly. No latency limit applies, and a run in which no hash was refused fails, since it was no overload.

**What is recorded**, for each run: k6's latencies; from auth1's metrics, the time of a hash, the wait for a hashing slot
and for a database connection (`auth1_db_pool_wait_seconds`), and the refused hashes; from Docker, CPU, memory and the
share of scheduling periods in which a container was throttled. Go uses no more threads than the limit has CPUs, so
throttling stays low even when the CPU is the bound: read the CPU against the limit.

### What it does not show

- Requests come evenly spaced. Real ones come in bursts, so leave room above the target.
- k6 asks the replicas in turn, over plain HTTP inside one machine: no proxy, no TLS, no network.
- The database is small and on the same machine, without TLS or replication.
- Memory is sampled once a second. A shorter peak is missed, but not a kill.

## On this machine

`make load` on a laptop shows that the scripts work, and can compare two commits. It proves no target, and the report
says so at its top.

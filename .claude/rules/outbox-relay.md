---
paths:
  - "internal/worker/relay/**"
  - "internal/adapters/amqp/**"
  - "internal/app/{relay,events,outbox}*.go"
  - "internal/adapters/postgres/{relay,events,outbox,parked,listen}*.go"
  - "internal/testing/{eventtest,rabbitmqtest}/**"
  - "cmd/auth1/{events,outbox}*.go"
  - "internal/testing/fakes/events*.go"
---

# Delivery and event relays

## Relay (TDD-06 §3.2, §3.3)

- `internal/worker/relay.Deliveries` sends delivery rows through `app.DeliveryOutbox`
  (`postgres.DeliveryOutbox`).
- The claim is a lease: one short transaction (`FOR UPDATE OF o SKIP LOCKED`) drops rows whose challenge is
  not open (`dropped: challenge closed`) and notices older than 24 h, parks bodies that are not delivery
  requests, and sets `attempts + 1` and `next_attempt_at = now() + lease` on the rest.
- `Send` runs outside any transaction (G-4), and `Publish` / `Retry` (capped at the request's `deadline`) /
  `Park` apply only while `attempts` and `next_attempt_at` are still what the claim set
  (`ClaimedDelivery.Lease`), else `app.ErrClaimLost`.
- A dead relay's row is sent again when its 30 s lease ends, with the same `request_id`.
- `relay.Backoff` is TDD-06 §3.1's (1 s doubling to 5 min, ±20%); a retry at `outbox.max_attempts`, a parked
  outcome and the zero outcome park.
- `Claim` returns an `app.DeliveryClaim`: the leased rows, how many rows it locked (the relay claims again
  while that is all it asked for, so dropped rows never hold back due ones) and the rows it parked for their
  body, which the relay logs.
- Each relay has 8 senders and claims only for idle ones; it wakes on `postgres.Listener` (a pgx connection
  of its own on `auth1_outbox`, reconnecting; with the readiness probe's and the job leader's, `max_conns` +
  3 per instance) and on `outbox.poll_interval`, and records `auth1_outbox_age_seconds` /
  `auth1_outbox_parked` (destination `delivery`) every 15 s, from the partial indexes
  `outbox_delivery_pending` and `outbox_parked` (migration `000003`).
- `serve` runs both in its errgroup.
- The serve tests use `serveEnv` (development with `capture`, since they read `/dev/messages`);
  `serveDeps.resolver` replaces the in-process resolver in tests.

## Events (TDD-06 §3.1, §4)

- `app.EventTypes` / `app.EventDataVersion` are the catalogue of the 14 types (`test/contract` keeps it
  equal to `api/asyncapi.yaml`'s messages).
- `postgres.EventOutbox` (`app.EventOutbox`) claims as a lease, like the delivery outbox: the §3.1 query (no
  earlier unpublished event of the account, leased or parked) with `FOR UPDATE OF o SKIP LOCKED`, then
  `attempts + 1` and `next_attempt_at` = the lease end, which the claim returns as `Lease`; outcomes are
  fenced on both (`app.ErrClaimLost`), for deliveries too, so an operator's retry, which resets `attempts`,
  cannot let a stale claim through.
- `internal/adapters/amqp`: `Envelope` is the CloudEvent (`time` is `created_at`, microseconds, UTC);
  `Publisher` (`app.EventPublisher`) reads `amqp.url_file` (amqps outside development; the URL never in an
  error), declares `events.exchange` (topic, durable), publishes with confirms (`app.ErrBrokerUnavailable`,
  `app.ErrPublishRejected`) and reconnects itself (1 s to 30 s); `connection.blocked` makes it report no
  connection, `publish_timeout` bounds the send too (a send still blocked closes the socket), and
  connections close with a deadline.
- `relay.Events` claims nothing while `Connected()` is false; `ErrBrokerUnavailable` (connection lost, no
  confirm in time) is `EventOutbox.Defer`, which gives the attempt back, so it never parks; a nack retries
  and parks at `max_attempts`; an unknown type or unpublishable data parks at once.
- Both relays run `relay.leaseLoop` (claim for idle workers, wake, poll, gauges).
- `serve` runs both (the publisher stops after the relay), registers `broker` as a non-critical readiness
  check, and in development turns the relay off, with a warning, when `amqp.url_file` is empty (the
  example's is).
- `auth1 outbox list --parked | retry <id> | skip <id> --actor <name>` is `ops.Outbox` over
  `postgres.ParkedOutbox` (only parked rows, else `app.ErrNotParked`), audited as the operator.
- The contract lets `data` have unknown fields (SDD D-15), and `eventtest.New` closes it again, so a new field of an
  event fails the tests until `api/asyncapi.yaml` names it.
- Tests validate bodies with `internal/testing/eventtest` (`New(t).Check(t, body)`) and use
  `internal/testing/rabbitmqtest` (`URL`, `Exchange` per test, `Consume`, `NewServer` with `Stop`/`Start`);
  a package using both containers has `TestMain` call `os.Exit(pgtest.Run(func() int { return
  rabbitmqtest.Run(m.Run) }))`.
- `fakes.NewEventPublisher` records, fails (`FailNext`), disconnects and blocks (a blocked call whose
  context ends is `ErrBrokerUnavailable`).
- `rabbitmqtest.Server` also has `Pause`/`Resume` (a broker that stops reading, through
  `dockertest.Proxy.Pause`) and `Alarm` (a memory alarm); `outbox.*` is validated (`publish_timeout` at most
  20 s).

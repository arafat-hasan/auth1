// Package relay hands committed outbox rows to their destination (TDD-06 §3, TDD-08 §7). Every
// replica runs it; rows are claimed with SKIP LOCKED, so no leader is needed.
//
// Deliveries (TDD-06 §3.2, §3.3) are claimed as leases through app.DeliveryOutbox, sent through
// app.MessageDelivery outside any transaction (G-4), and recorded by outcome. The relay wakes on
// the LISTEN channel and polls as the safety net.
//
// Events (TDD-06 §3.1) are claimed as leases through app.EventOutbox, at most the earliest
// unpublished event of each account, published through app.EventPublisher outside any
// transaction and recorded by outcome, so one account's events go out in version order (I-8).
// While the publisher has no broker connection, or the broker blocks it, nothing is claimed; a
// publish that meets an outage gives its attempt back, so an outage never parks an event. Both
// relays run leaseLoop.
package relay

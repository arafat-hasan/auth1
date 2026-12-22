// Package idempotency runs the idempotency component end to end (TDD-05 §4, I-9, T-26): the
// Idempotency-Key middleware, app.Idempotency and the PostgreSQL repositories, behind a test-only
// handler, which can refuse or fail on demand.
package idempotency

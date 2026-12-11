// Package ops implements the operator commands of the auth1 binary (TDD-08 §1).
//
// Outbox lists, retries and skips parked outbox rows (TDD-06 §3.1). Every command is audited as
// the operator who ran it (SDD §6), and acts only on rows that are parked.
package ops

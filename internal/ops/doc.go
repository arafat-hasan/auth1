// Package ops implements the operator commands of the auth1 binary (TDD-08 §1).
//
// Outbox lists, retries and skips parked outbox rows (TDD-06 §3.1); Keys lists the signing keys and
// lets one sign without its wait (TDD-04 §5.3); Sessions revokes sessions (TDD-04 §2); Fields
// re-encrypts the stored values and Indexes rebuilds the blind indexes after a key change (TDD-01
// §3); Accounts erases a deleted account (TDD-01 §5.1). Every run is audited as the operator who ran
// it (SDD §6): a change in its own transaction, a failure or an interruption after it, with a fixed
// reason. No output, error or audit entry holds a value, key or token (G-6).
package ops

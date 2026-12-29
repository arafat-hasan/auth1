// Command notification is a fake notification service for the local stack (TDD-08 §9). It accepts
// auth1's delivery requests (TDD-06 §8.1), resolves their references through auth1's hook as a
// configured service caller (TDD-06 §6), and serves the resolved messages to whoever asks, so that a
// person or a test can read a code or a link.
//
// It keeps resolved values in memory, which the contract forbids a real service to do. It is not
// part of the auth1 binary or image; never deploy it.
package main

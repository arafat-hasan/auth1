// Package mfa holds the pure rules of the second factor (TDD-03 §3.1–§3.2): TOTP codes (RFC 6238
// over HMAC-SHA1, 30 s steps, 6 digits) and their match within the configured skew, and the
// normalisation of recovery codes. It does no I/O: the caller passes in the time and the secret,
// and computes MACs itself.
package mfa

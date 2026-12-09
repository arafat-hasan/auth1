package mfa

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP is HMAC-SHA1 (TDD-03 §3.1); not used for hashing.
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"time"
)

// StepSeconds is the length of a TOTP time step (RFC 6238 X).
const StepSeconds = 30

// Digits is the length of a TOTP code (TDD-03 §3.1).
const Digits = 6

// Step returns the time step of t: floor(unix seconds / 30), T0 = 0.
func Step(t time.Time) int64 {
	u := t.Unix()
	s := u / StepSeconds
	if u%StepSeconds < 0 {
		s--
	}
	return s
}

// Code returns the RFC 4226 code of secret for step, in digits digits (1–9): HMAC-SHA1 over the
// big-endian step, dynamic truncation, then modulo 10^digits.
func Code(secret []byte, step int64, digits int) uint32 {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step)) //nolint:gosec // the step's bits, as RFC 6238 counts them.
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return bin % mod
}

// Match reports whether code, exactly Digits ASCII digits, is secret's code for a step within
// skew of now's, and returns the highest such step: accepting it closes every earlier one
// (I-19). Every candidate is computed and compared in constant time, with no early exit, so the
// time taken does not say which step matched. A malformed code, an empty secret or a negative
// skew never matches.
func Match(secret, code []byte, now time.Time, skew int) (int64, bool) {
	if len(secret) == 0 || skew < 0 || !digitsOnly(code) {
		return 0, false
	}
	s := Step(now)
	var (
		found int
		step  int64
	)
	for c := s - int64(skew); c <= s+int64(skew); c++ {
		want := fmt.Appendf(make([]byte, 0, Digits), "%0*d", Digits, Code(secret, c, Digits))
		eq := subtle.ConstantTimeCompare(want, code)
		step = int64(subtle.ConstantTimeSelect(eq, int(c), int(step)))
		found |= eq
	}
	return step, found == 1
}

// digitsOnly reports whether b is exactly Digits ASCII digits.
func digitsOnly(b []byte) bool {
	if len(b) != Digits {
		return false
	}
	bad := 0
	for _, c := range b {
		if c < '0' || c > '9' {
			bad = 1
		}
	}
	return bad == 0
}

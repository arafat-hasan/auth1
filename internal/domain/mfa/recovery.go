package mfa

// RecoveryCodeLength is the length of a recovery code without its hyphen (TDD-03 §3.2).
const RecoveryCodeLength = 10

// crockford marks the bytes of the Crockford base32 alphabet: 0-9 and A-Z without I, L, O, U.
var crockford = func() (t [256]bool) {
	for _, c := range []byte("0123456789ABCDEFGHJKMNPQRSTVWXYZ") {
		t[c] = true
	}
	return t
}()

// NormaliseRecoveryCode applies TDD-03 §3.2's input normalisation to in, without changing it:
// ASCII upper-case, spaces and hyphens dropped, I and L read as 1 and O as 0. It reports false
// unless the result is exactly RecoveryCodeLength Crockford base32 characters. The result is a
// new slice the caller zeroes once it is done with it.
func NormaliseRecoveryCode(in []byte) ([]byte, bool) {
	out := make([]byte, 0, RecoveryCodeLength)
	for _, c := range in {
		if c == ' ' || c == '-' {
			continue
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		switch c {
		case 'I', 'L':
			c = '1'
		case 'O':
			c = '0'
		}
		if !crockford[c] || len(out) == RecoveryCodeLength {
			clear(out)
			return nil, false
		}
		out = append(out, c)
	}
	if len(out) != RecoveryCodeLength {
		clear(out)
		return nil, false
	}
	return out, true
}

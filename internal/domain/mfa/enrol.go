package mfa

import (
	"encoding/base32"
	"fmt"
	"io"
	"net/url"
	"strings"
)

// SecretBytes is the length of a TOTP secret: 160 bits (TDD-03 §4.1).
const SecretBytes = 20

// secretEncoding is RFC 4648 base32 without padding, as authenticator apps read it.
var secretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret draws a TOTP secret of SecretBytes from r (crypto/rand.Reader outside tests). The
// caller zeroes it once it is sealed.
func NewSecret(r io.Reader) ([]byte, error) {
	s := make([]byte, SecretBytes)
	if _, err := io.ReadFull(r, s); err != nil {
		return nil, fmt.Errorf("totp secret: read random: %w", err)
	}
	return s, nil
}

// EncodeSecret is secret in base32 without padding: the form shown for manual entry.
func EncodeSecret(secret []byte) string { return secretEncoding.EncodeToString(secret) }

// URI is the otpauth:// key URI of secret (TDD-03 §4.1):
// otpauth://totp/<issuer>:<label>?secret=…&issuer=<issuer>&algorithm=SHA1&digits=6&period=30,
// without ":<label>" when label is empty. The issuer and label are escaped, spaces as %20.
func URI(issuer, label string, secret []byte) string {
	path := escape(issuer)
	if label != "" {
		path += ":" + escape(label)
	}
	return fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
		path, EncodeSecret(secret), escape(issuer), Digits, StepSeconds)
}

// escape percent-encodes s for both the URI's path and its query, a space as %20.
func escape(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }

// NewRecoveryCode keeps 50 bits, 5 per character: it holds only for codes of 10 characters.
var _ = [1]struct{}{}[RecoveryCodeLength-10]

// crockfordAlphabet is Crockford base32: 0-9 and A-Z without I, L, O, U.
const crockfordAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewRecoveryCode draws a recovery code (TDD-03 §3.2): RecoveryCodeLength Crockford base32
// characters, 50 bits taken from seven bytes of r, so every code is equally likely. The caller
// clears it once it has its MAC and its shown form.
func NewRecoveryCode(r io.Reader) ([]byte, error) {
	var b [7]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return nil, fmt.Errorf("recovery code: read random: %w", err)
	}
	var v uint64
	for _, x := range b {
		v = v<<8 | uint64(x)
	}
	clear(b[:])
	v >>= 6 // 56 bits read, 50 kept
	c := make([]byte, RecoveryCodeLength)
	for i := RecoveryCodeLength - 1; i >= 0; i-- {
		c[i] = crockfordAlphabet[v&31]
		v >>= 5
	}
	return c, nil
}

// FormatRecoveryCode shows a code as XXXXX-XXXXX.
func FormatRecoveryCode(code []byte) string {
	h := len(code) / 2
	return string(code[:h]) + "-" + string(code[h:])
}

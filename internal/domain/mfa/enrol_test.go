package mfa_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/arafat-hasan/auth1/internal/domain/mfa"
)

func TestNewSecret(t *testing.T) {
	src := bytes.Repeat([]byte{7}, 64)
	s, err := mfa.NewSecret(bytes.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	if len(s) != mfa.SecretBytes || mfa.SecretBytes != 20 {
		t.Fatalf("secret has %d bytes, SecretBytes %d", len(s), mfa.SecretBytes)
	}
	if _, err := mfa.NewSecret(bytes.NewReader(src[:19])); err == nil {
		t.Error("a short reader gave a secret")
	}
	if _, err := mfa.NewSecret(iotest.ErrReader(bytes.ErrTooLarge)); err == nil {
		t.Error("a failing reader gave a secret")
	}
}

func TestEncodeSecret(t *testing.T) {
	// RFC 6238's test key, base32 as authenticators expect it.
	got := mfa.EncodeSecret([]byte("12345678901234567890"))
	if got != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" {
		t.Errorf("EncodeSecret = %q", got)
	}
	s := mfa.EncodeSecret(bytes.Repeat([]byte{0xff}, 20))
	if len(s) != 32 || strings.Contains(s, "=") {
		t.Errorf("EncodeSecret of 20 bytes = %q", s)
	}
}

func TestURI(t *testing.T) {
	secret := []byte("12345678901234567890")
	const q = "?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=%s&algorithm=SHA1&digits=6&period=30"
	for _, tc := range []struct {
		name, issuer, label, want string
	}{
		{"email", "Example", "someone@example.com", "otpauth://totp/Example:someone%40example.com" + strings.Replace(q, "%s", "Example", 1)},
		{"display name", "Example", "Ada Lovelace: Esq", "otpauth://totp/Example:Ada%20Lovelace%3A%20Esq" + strings.Replace(q, "%s", "Example", 1)},
		{"no label", "Example", "", "otpauth://totp/Example" + strings.Replace(q, "%s", "Example", 1)},
		{"issuer escaped", "Big Co:&", "a", "otpauth://totp/Big%20Co%3A%26:a" + strings.Replace(q, "%s", "Big%20Co%3A%26", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := mfa.URI(tc.issuer, tc.label, secret)
			if got != tc.want {
				t.Errorf("URI\n got %s\nwant %s", got, tc.want)
			}
			u, err := url.Parse(got)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
			if err != nil || !bytes.Equal(raw, secret) || u.Query().Get("issuer") != tc.issuer {
				t.Errorf("query secret %q issuer %q (%v)", raw, u.Query().Get("issuer"), err)
			}
		})
	}
}

func TestNewRecoveryCode(t *testing.T) {
	// Seven zero bytes are the code of all zeros; seven 0xff bytes the code of all Zs.
	for src, want := range map[string]string{
		string(make([]byte, 7)):               "0000000000",
		string(bytes.Repeat([]byte{0xff}, 7)): "ZZZZZZZZZZ",
	} {
		c, err := mfa.NewRecoveryCode(strings.NewReader(src))
		if err != nil || string(c) != want {
			t.Errorf("NewRecoveryCode = %q, %v; want %q", c, err, want)
		}
	}
	if _, err := mfa.NewRecoveryCode(strings.NewReader("short")); err == nil {
		t.Error("a short reader gave a code")
	}

	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	var seen [mfa.RecoveryCodeLength]map[byte]bool
	for i := range seen {
		seen[i] = map[byte]bool{}
	}
	r := bytes.NewReader(randomBytes(t, 7*10000))
	for range 10000 {
		c, err := mfa.NewRecoveryCode(r)
		if err != nil {
			t.Fatal(err)
		}
		if len(c) != mfa.RecoveryCodeLength {
			t.Fatalf("code %q", c)
		}
		for i, ch := range c {
			if !strings.ContainsRune(alphabet, rune(ch)) {
				t.Fatalf("code %q has %q", c, ch)
			}
			seen[i][ch] = true
		}
		n, ok := mfa.NormaliseRecoveryCode([]byte(mfa.FormatRecoveryCode(c)))
		if !ok || !bytes.Equal(n, c) {
			t.Fatalf("normalised %q = %q, %t", mfa.FormatRecoveryCode(c), n, ok)
		}
	}
	for i, s := range seen {
		if len(s) != len(alphabet) {
			t.Errorf("position %d saw %d of %d characters", i, len(s), len(alphabet))
		}
	}
}

func TestFormatRecoveryCode(t *testing.T) {
	if got := mfa.FormatRecoveryCode([]byte("ABCDEFGH01")); got != "ABCDE-FGH01" {
		t.Errorf("FormatRecoveryCode = %q", got)
	}
}

// randomBytes returns n bytes from crypto/rand.
func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

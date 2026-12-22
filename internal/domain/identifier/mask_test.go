package identifier_test

import (
	"testing"

	"github.com/arafat-hasan/auth1/internal/domain/identifier"
)

// TestMaskPhone checks the masked phone of a password reset (TDD-02 §6): the last four digits,
// every digit before them as a bullet, the "+" dropped.
func TestMaskPhone(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"+447700900100": "••••••••0100",
		"+15550100":     "••••0100",
		"+1234":         "1234",
		"+12":           "12",
		"":              "",
	}
	for in, want := range tests {
		if got := identifier.MaskPhone(in); got != want {
			t.Errorf("MaskPhone(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestMaskEmail checks the masked email of GET /v1/me: the local part's first character, then
// "•••", then the domain as stored. The first character is a whole code point.
func TestMaskEmail(t *testing.T) {
	t.Parallel()
	tests := map[string]string{
		"sam@example.com":   "s•••@example.com",
		"s@example.com":     "s•••@example.com",
		"émile@example.org": "é•••@example.org",
		"雪@example.jp":      "雪•••@example.jp",
		"no-at-sign":        "•••",
		"@example.com":      "•••@example.com",
	}
	for in, want := range tests {
		if got := identifier.MaskEmail(in); got != want {
			t.Errorf("MaskEmail(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestTypeMask: each built-in type masks its own values for GET /v1/me.
func TestTypeMask(t *testing.T) {
	t.Parallel()
	if got := (identifier.Email{}).Mask("sam@example.com"); got != "s•••@example.com" {
		t.Errorf("Email.Mask = %q", got)
	}
	if got := (identifier.Phone{}).Mask("+447700900100"); got != "••••••••0100" {
		t.Errorf("Phone.Mask = %q", got)
	}
}

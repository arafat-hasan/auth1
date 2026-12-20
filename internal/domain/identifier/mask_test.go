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

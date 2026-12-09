package mfa_test

import (
	"bytes"
	"testing"

	"github.com/arafat-hasan/auth1/internal/domain/mfa"
)

func TestNormaliseRecoveryCode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		want string // empty: refused
	}{
		{"ABCDE-FGHJK", "ABCDEFGHJK"},
		{"abcde-fghjk", "ABCDEFGHJK"},
		{" abcde fghjk ", "ABCDEFGHJK"},
		{"AB-CD-EF-GH-JK", "ABCDEFGHJK"},
		{"0123456789", "0123456789"},
		{"MNPQR-STVWX", "MNPQRSTVWX"},
		{"YZ012-34567", "YZ01234567"},
		{"IIIII-LLLLL", "1111111111"},
		{"ooooo-iilll", "0000011111"},
		{"ABCDE-FGHJU", ""},  // U is not Crockford
		{"ABCDE-FGHJ", ""},   // 9
		{"ABCDE-FGHJKM", ""}, // 11
		{"ABCDE_FGHJK", ""},
		{"ABCDE\tFGHJK", ""},
		{"ÀBCDE-FGHJK", ""},
		{"ＡBCDE-FGHJK", ""},
		{"", ""},
		{"----- -----", ""},
	} {
		got, ok := mfa.NormaliseRecoveryCode([]byte(tc.in))
		if ok != (tc.want != "") {
			t.Errorf("%q: ok = %v, want %v", tc.in, ok, tc.want != "")
			continue
		}
		if ok && string(got) != tc.want {
			t.Errorf("%q: %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestNormaliseRecoveryCodeKeepsInput: the caller's bytes are not changed, so the caller can
// zero them.
func TestNormaliseRecoveryCodeKeepsInput(t *testing.T) {
	t.Parallel()
	in := []byte("abcde-fghjk")
	if _, ok := mfa.NormaliseRecoveryCode(in); !ok {
		t.Fatal("refused")
	}
	if string(in) != "abcde-fghjk" {
		t.Fatalf("input changed to %q", in)
	}
}

func validRecovery(b []byte) bool {
	if len(b) != 10 {
		return false
	}
	for _, c := range b {
		if !bytes.ContainsRune([]byte("0123456789ABCDEFGHJKMNPQRSTVWXYZ"), rune(c)) {
			return false
		}
	}
	return true
}

func FuzzNormaliseRecoveryCode(f *testing.F) {
	for _, s := range []string{"ABCDE-FGHJK", "abcde fghjk", "IIIII-OOOOO", "U", ""} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		a, okA := mfa.NormaliseRecoveryCode(in)
		b, okB := mfa.NormaliseRecoveryCode(in)
		if okA != okB || !bytes.Equal(a, b) {
			t.Fatalf("not deterministic on %q", in)
		}
		if !okA {
			return
		}
		if !validRecovery(a) {
			t.Fatalf("%q normalised to invalid %q", in, a)
		}
		again, ok := mfa.NormaliseRecoveryCode(a)
		if !ok || !bytes.Equal(again, a) {
			t.Fatalf("not idempotent: %q then %q (%v)", a, again, ok)
		}
	})
}

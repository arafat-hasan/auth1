package mfa_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/domain/mfa"
)

// rfcSecret is the SHA-1 key of RFC 6238 Appendix B.
var rfcSecret = []byte("12345678901234567890")

// TestCodeRFC6238 checks the SHA-1 vectors of RFC 6238 Appendix B, in 8 digits and in the 6
// digits auth1 uses.
func TestCodeRFC6238(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		unix  int64
		eight uint32
		six   uint32
	}{
		{59, 94287082, 287082},
		{1111111109, 7081804, 81804},
		{1111111111, 14050471, 50471},
		{1234567890, 89005924, 5924},
		{2000000000, 69279037, 279037},
		{20000000000, 65353130, 353130},
	} {
		step := mfa.Step(time.Unix(tc.unix, 0))
		if got := mfa.Code(rfcSecret, step, 8); got != tc.eight {
			t.Errorf("T=%d: 8-digit code %08d, want %08d", tc.unix, got, tc.eight)
		}
		if got := mfa.Code(rfcSecret, step, 6); got != tc.six {
			t.Errorf("T=%d: 6-digit code %06d, want %06d", tc.unix, got, tc.six)
		}
	}
}

func TestStep(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		unix int64
		want int64
	}{{0, 0}, {29, 0}, {30, 1}, {59, 1}, {60, 2}, {1111111109, 37037036}} {
		if got := mfa.Step(time.Unix(tc.unix, 0)); got != tc.want {
			t.Errorf("Step(%d) = %d, want %d", tc.unix, got, tc.want)
		}
	}
}

func codeOf(step int64) []byte { return fmt.Appendf(nil, "%06d", mfa.Code(rfcSecret, step, 6)) }

func TestMatchSkew(t *testing.T) {
	t.Parallel()
	now := time.Unix(1234567890, 0)
	s := mfa.Step(now)
	for _, tc := range []struct {
		name   string
		offset int64
		skew   int
		ok     bool
	}{
		{"current", 0, 1, true},
		{"one behind", -1, 1, true},
		{"one ahead", 1, 1, true},
		{"two behind", -2, 1, false},
		{"two ahead", 2, 1, false},
		{"two behind, skew 2", -2, 2, true},
		{"three ahead, skew 2", 3, 2, false},
		{"current, skew 0", 0, 0, true},
		{"one behind, skew 0", -1, 0, false},
		{"one ahead, skew 0", 1, 0, false},
	} {
		step, ok := mfa.Match(rfcSecret, codeOf(s+tc.offset), now, tc.skew)
		if ok != tc.ok {
			t.Errorf("%s: ok = %v, want %v", tc.name, ok, tc.ok)
			continue
		}
		if ok && step != s+tc.offset {
			t.Errorf("%s: step %d, want %d", tc.name, step, s+tc.offset)
		}
	}
}

// TestMatchClockSkew is R-3 in the domain: a code of step s, made at either edge of s, matches
// on a server whose clock is 29 s behind or ahead, with skew 1.
func TestMatchClockSkew(t *testing.T) {
	t.Parallel()
	start := time.Unix(1234567890, 0).Truncate(30 * time.Second)
	s := mfa.Step(start)
	for _, at := range []time.Time{start, start.Add(29 * time.Second)} {
		for _, offset := range []time.Duration{-29 * time.Second, 29 * time.Second} {
			step, ok := mfa.Match(rfcSecret, codeOf(s), at.Add(offset), 1)
			if !ok || step != s {
				t.Errorf("made at %s, server %s: step %d ok %v, want %d", at, offset, step, ok, s)
			}
		}
	}
}

func TestMatchMalformed(t *testing.T) {
	t.Parallel()
	now := time.Unix(1234567890, 0)
	good := codeOf(mfa.Step(now))
	for _, code := range [][]byte{
		nil, {}, good[:5], append(append([]byte{}, good...), '0'),
		[]byte("12a456"), []byte(" 12345"), []byte("１２３４５６"), []byte("-12345"), []byte("+12345"),
	} {
		if _, ok := mfa.Match(rfcSecret, code, now, 1); ok {
			t.Errorf("Match(%q) ok", code)
		}
	}
	if _, ok := mfa.Match(nil, good, now, 1); ok {
		t.Error("Match with no secret ok")
	}
	if _, ok := mfa.Match(rfcSecret, good, now, -1); ok {
		t.Error("Match with a negative skew ok")
	}
}

func FuzzMatch(f *testing.F) {
	f.Add([]byte("287082"), int64(59), 1)
	f.Add([]byte("12a456"), int64(1111111109), 0)
	f.Add([]byte(""), int64(0), 3)
	f.Fuzz(func(t *testing.T, code []byte, unix int64, skew int) {
		if unix < 0 || unix > 1<<40 || skew < 0 || skew > 10 {
			return
		}
		now := time.Unix(unix, 0)
		step, ok := mfa.Match(rfcSecret, code, now, skew)
		if !ok {
			return
		}
		s := mfa.Step(now)
		if step < s-int64(skew) || step > s+int64(skew) {
			t.Fatalf("step %d outside %d±%d", step, s, skew)
		}
		if string(codeOf(step)) != string(code) {
			t.Fatalf("matched %q at step %d whose code is %s", code, step, codeOf(step))
		}
	})
}

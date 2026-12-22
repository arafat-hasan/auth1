package account

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// TestTOTPFactorRedactsSecret checks that a TOTP factor never prints its secret, under fmt or
// slog (G-6).
func TestTOTPFactorRedactsSecret(t *testing.T) {
	t.Parallel()
	step := int64(7)
	f := TOTPFactor{Secret: []byte("JBSWY3DPEHPK3PXP"), LastStep: &step}

	var logged bytes.Buffer
	slog.New(slog.NewTextHandler(&logged, nil)).Info("factor", "f", f, "p", &f)
	for _, out := range []string{
		fmt.Sprint(f), fmt.Sprintf("%v %+v %#v %s", f, f, f, f), fmt.Sprint(&f), logged.String(),
	} {
		// The secret's bytes, as text or as the decimal list %v prints for a []byte.
		if strings.Contains(out, "JBSWY3DP") || strings.Contains(out, "74 66 83") {
			t.Errorf("output %q holds the secret", out)
		}
	}
}

// TestProfileChangeRedacts: a profile change prints and logs without the display name, under
// every verb and slog's JSON handler (G-6).
func TestProfileChangeRedacts(t *testing.T) {
	t.Parallel()
	name, locale := "Grace Hopper", "fr"
	c := ProfileChange{DisplayName: &name, Locale: &locale}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("change", "c", c)
	for _, out := range []string{fmt.Sprintf("%v %+v %#v %s %d %q", c, c, c, c, c, c), logged.String()} {
		if strings.Contains(out, "Grace") {
			t.Errorf("printed %q", out)
		}
	}
}

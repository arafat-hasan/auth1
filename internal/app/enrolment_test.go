package app_test

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// TestEnrolmentTypesRedact: the enrolment's commands and results print and log without the
// handle, the secret, the URI, the code or the recovery codes (G-6).
func TestEnrolmentTypesRedact(t *testing.T) {
	t.Parallel()
	const (
		handle = "HANDLEhandleHANDLEhandleHANDLEhandleHANDLE1"
		secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" //nolint:gosec // RFC 6238's public test key, in base32
		uri    = "otpauth://totp/Example:someone%40example.com?secret=" + secret
	)
	values := []any{
		app.StartEnrolment{Handle: flow.Secret(handle)},
		app.TOTPSetup{Secret: secret, URI: uri},
		app.ConfirmEnrolment{Handle: flow.Secret(handle), Code: flow.Secret("314159")},
		app.Enrolled{RecoveryCodes: []string{"ABCDE-FGH01"}},
	}
	for _, v := range values {
		var logged bytes.Buffer
		slog.New(slog.NewJSONHandler(&logged, nil)).Info("x", "v", v)
		for _, out := range []string{fmt.Sprintf("%v", v), fmt.Sprintf("%+v", v), fmt.Sprintf("%#v", v), fmt.Sprint(v), logged.String()} {
			for _, s := range []string{handle, secret, "otpauth", "someone", "314159", "ABCDE"} {
				if strings.Contains(out, s) {
					t.Errorf("%T prints %q: %s", v, s, out)
				}
			}
		}
	}
}

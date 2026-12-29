package botdefence_test

import (
	"testing"

	"github.com/arafat-hasan/auth1/internal/adapters/botdefence"
	"github.com/arafat-hasan/auth1/internal/app"
)

func TestAllowAll(t *testing.T) {
	t.Parallel()
	for _, a := range []app.BotAction{app.BotRegistration, app.BotResume, app.BotPasswordReset, app.BotSignInCode, ""} {
		if !(botdefence.AllowAll{}).Allow(t.Context(), app.BotCheck{Action: a}) {
			t.Errorf("%q refused", a)
		}
	}
}

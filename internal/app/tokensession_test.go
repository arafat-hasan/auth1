package app_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

// TestTokenSession: the one decision introspection and the bearer middleware share (TDD-04 §1,
// §6 step 3): the session must exist, be live, be the token's account's and client's, and the
// account able to hold a token.
func TestTokenSession(t *testing.T) {
	t.Parallel()
	sub := uuid.MustParse("0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7b01")
	live := app.IntrospectedSession{AccountID: sub, ClientID: "web", Live: true, Status: account.StatusActive}
	for _, tt := range []struct {
		name  string
		edit  func(*app.IntrospectedSession)
		found bool
		want  string
	}{
		{"active", nil, true, ""},
		{"suspended", func(s *app.IntrospectedSession) { s.Status = account.StatusSuspended }, true, ""},
		{"banned", func(s *app.IntrospectedSession) { s.Status = account.StatusBanned }, true, ""},
		{"unknown", nil, false, app.SessionUnknown},
		{"not live", func(s *app.IntrospectedSession) { s.Live = false }, true, app.SessionNotLive},
		{"another account", func(s *app.IntrospectedSession) { s.AccountID = uuid.New() }, true, app.SessionMismatch},
		{"another client", func(s *app.IntrospectedSession) { s.ClientID = "native" }, true, app.SessionMismatch},
		{"pending", func(s *app.IntrospectedSession) { s.Status = account.StatusPending }, true, app.SessionAccount},
		{"deleted", func(s *app.IntrospectedSession) { s.Status = account.StatusDeleted }, true, app.SessionAccount},
	} {
		s := live
		if tt.edit != nil {
			tt.edit(&s)
		}
		if got := app.TokenSession(s, tt.found, sub, "web"); got != tt.want {
			t.Errorf("%s: TokenSession = %q, want %q", tt.name, got, tt.want)
		}
	}
}

package app_test

import (
	"sync"
	"testing"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// again signs refreshEmail in with password on client, in a browser that holds cookie.
func (e *refreshEnv) again(t *testing.T, client, password string, cookie session.Secret) (app.SignInResult, error) {
	t.Helper()
	return e.signIn.Password(t.Context(), app.SignInPassword{ClientID: client, Type: "email", Value: refreshEmail,
		Password: flow.Secret(password), RefreshCookie: cookie, IP: mfaIP})
}

// replacedID is what the audit of session s's sign-in says it replaced, empty for nothing.
func (e *mfaEnv) replacedID(t *testing.T, s *app.SignedIn) string {
	t.Helper()
	var id string
	if err := e.su.QueryRowContext(t.Context(), `SELECT coalesce(details->>'replaced_session_id', '') FROM auth_audit
		WHERE action = 'sign_in' AND outcome = 'success' AND details->>'session_id' = ?`, s.SessionID.String()).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestSignInReplacesSession: a completed sign-in ends the session whose refresh cookie the request
// carries, by a rotated token too, and only one that is live and the same account's and client's.
func TestSignInReplacesSession(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		// cookie prepares the browser: it returns the session it held and its refresh cookie.
		cookie   func(t *testing.T, e *refreshEnv) (*app.SignedIn, session.Secret)
		client   string
		password string
		want     string // the old session's revoke reason
		replaced bool
	}{
		{name: "current token", client: "web", want: "replaced", replaced: true,
			cookie: func(t *testing.T, e *refreshEnv) (*app.SignedIn, session.Secret) {
				s := e.login(t, "web")
				return s, s.Refresh
			}},
		{name: "rotated token", client: "web", want: "replaced", replaced: true,
			cookie: func(t *testing.T, e *refreshEnv) (*app.SignedIn, session.Secret) {
				s := e.login(t, "web")
				if _, err := e.byCookie(t, s.Refresh, webOrigin); err != nil {
					t.Fatal(err)
				}
				return s, s.Refresh
			}},
		{name: "no cookie", client: "web",
			cookie: func(t *testing.T, e *refreshEnv) (*app.SignedIn, session.Secret) { return e.login(t, "web"), nil }},
		{name: "unknown token", client: "web",
			cookie: func(t *testing.T, e *refreshEnv) (*app.SignedIn, session.Secret) {
				return e.login(t, "web"), session.Secret("no such token")
			}},
		{name: "another client's session", client: "web",
			cookie: func(t *testing.T, e *refreshEnv) (*app.SignedIn, session.Secret) {
				s := e.login(t, "web")
				e.exec(t, "UPDATE sessions SET client_id = 'secure' WHERE id = ?", s.SessionID)
				return s, s.Refresh
			}},
		{name: "another account's session", client: "web",
			cookie: func(t *testing.T, e *refreshEnv) (*app.SignedIn, session.Secret) {
				s := e.login(t, "web")
				e.exec(t, "UPDATE sessions SET account_id = ? WHERE id = ?", e.accountID, s.SessionID)
				return s, s.Refresh
			}},
		{name: "a native client", client: "native",
			cookie: func(t *testing.T, e *refreshEnv) (*app.SignedIn, session.Secret) {
				s := e.login(t, "native")
				return s, s.Refresh
			}},
		{name: "a session that has ended", client: "web", want: "signed_out",
			cookie: func(t *testing.T, e *refreshEnv) (*app.SignedIn, session.Secret) {
				s := e.login(t, "web")
				e.exec(t, "UPDATE sessions SET revoked_at = now(), revoke_reason = 'signed_out' WHERE id = ?", s.SessionID)
				return s, s.Refresh
			}},
		{name: "an expired session", client: "web",
			cookie: func(t *testing.T, e *refreshEnv) (*app.SignedIn, session.Secret) {
				s := e.login(t, "web")
				e.exec(t, "UPDATE sessions SET idle_expires_at = now() - interval '1 second' WHERE id = ?", s.SessionID)
				return s, s.Refresh
			}},
		{name: "a wrong password", client: "web", password: "wrong",
			cookie: func(t *testing.T, e *refreshEnv) (*app.SignedIn, session.Secret) {
				s := e.login(t, "web")
				return s, s.Refresh
			}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newRefreshEnv(t)
			old, cookie := tt.cookie(t, e)
			other := e.login(t, "web") // of another browser: never touched
			password := tt.password
			if password == "" {
				password = mfaPassword
			}
			res, err := e.again(t, tt.client, password, cookie)
			if got := e.revokeReason(t, old); got != tt.want {
				t.Errorf("the old session's revoke reason = %q, want %q", got, tt.want)
			}
			if got := e.revokeReason(t, other); got != "" {
				t.Errorf("the other browser's session was revoked: %s", got)
			}
			if tt.password != "" {
				checkDomainCode(t, "sign-in", err, domain.CodeInvalidCredentials)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := e.revokeReason(t, res.Tokens); got != "" {
				t.Errorf("the new session was revoked: %s", got)
			}
			var want string
			if tt.replaced {
				want = old.SessionID.String()
			}
			if got := e.replacedID(t, res.Tokens); got != want {
				t.Errorf("replaced_session_id = %q, want %q", got, want)
			}
		})
	}
}

// TestSecondFactorReplacesSession: the session lives until the sign-in is complete, and the cookie of
// the request that completes it counts.
func TestSecondFactorReplacesSession(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	old := e.login(t, "web")
	e.exec(t, "UPDATE sessions SET account_id = ? WHERE id = ?", e.accountID, old.SessionID) // the account with TOTP
	res, err := e.signIn.Password(t.Context(), app.SignInPassword{ClientID: "web", Type: "email", Value: mfaEmail,
		Password: flow.Secret(mfaPassword), RefreshCookie: old.Refresh, IP: mfaIP})
	if err != nil || res.Step == nil {
		t.Fatalf("first step = %v, %v", res, err)
	}
	second := func(code flow.Secret) (app.SignedIn, error) {
		return e.signIn.SecondFactor(t.Context(), app.SignInSecondFactor{Handle: res.Step.Handle, Value: totpValue(code),
			RefreshCookie: old.Refresh, IP: mfaIP})
	}
	_, err = second(e.wrongTOTP())
	checkDomainCode(t, "wrong code", err, domain.CodeCodeInvalid)
	if got := e.revokeReason(t, old); got != "" {
		t.Fatalf("revoked before the sign-in was complete: %s", got)
	}
	signed, err := second(e.totpNow())
	if err != nil {
		t.Fatal(err)
	}
	if got := e.revokeReason(t, old); got != "replaced" {
		t.Errorf("revoke reason = %q, want replaced", got)
	}
	if got := e.replacedID(t, &signed); got != old.SessionID.String() {
		t.Errorf("replaced_session_id = %q, want %s", got, old.SessionID)
	}
}

// TestSignInReplacesDuringRefresh races the sign-in with a refresh of the session it replaces (another
// tab): neither fails or deadlocks (G-5), and the session has ended whoever wins.
func TestSignInReplacesDuringRefresh(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	for range 10 {
		old := e.login(t, "web")
		var (
			wg               sync.WaitGroup
			signErr, refrErr error
		)
		wg.Add(2)
		go func() { defer wg.Done(); _, signErr = e.again(t, "web", mfaPassword, old.Refresh) }()
		go func() { defer wg.Done(); _, refrErr = e.byCookie(t, old.Refresh, webOrigin) }()
		wg.Wait()
		if signErr != nil {
			t.Fatalf("sign-in: %v", signErr)
		}
		if refrErr != nil {
			checkDomainCode(t, "refresh", refrErr, domain.CodeSessionInvalid)
		}
		if got := e.revokeReason(t, old); got != "replaced" {
			t.Fatalf("revoke reason = %q, want replaced", got)
		}
	}
}

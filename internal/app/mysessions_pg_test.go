package app_test

// The account's own sessions on PostgreSQL (TDD-04 §2): revoking one, revoking every other, and
// sign-out. Revocations use user_revoked and signed_out; none emits an event.

import (
	"log/slog"
	"testing"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
)

type mySessionsEnv struct {
	*refreshEnv
	my *app.MySessions
}

func newMySessionsEnv(t *testing.T) *mySessionsEnv {
	t.Helper()
	e := &mySessionsEnv{refreshEnv: newRefreshEnv(t)}
	var err error
	e.my, err = app.NewMySessions(app.MySessionsDeps{UnitOfWork: e.uow, Accounts: e.repo, Sessions: e.sessions,
		Audit: e.audit, Logger: slog.New(slog.NewTextHandler(e.logs, nil))},
		app.MySessionsOptions{Origins: testOrigins, Grace: refreshGrace})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// cur is the session of s on client as the bearer middleware gives it.
func (e *mySessionsEnv) cur(s *app.SignedIn, client string) app.CurrentSession {
	return app.CurrentSession{AccountID: e.user.ID, SessionID: s.SessionID, ClientID: client}
}

// outboxRows counts the account's outbox rows of any destination.
func (e *mySessionsEnv) outboxRows(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.su.QueryRowContext(t.Context(), "SELECT count(*) FROM outbox WHERE subject = ?", e.user.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRevokeOne(t *testing.T) {
	t.Parallel()
	e := newMySessionsEnv(t)
	a, b := e.login(t, "web"), e.login(t, "native")
	rows, version := e.outboxRows(t), e.version(t, e.user.ID)
	if err := e.my.RevokeOne(t.Context(), e.cur(a, "web"), b.SessionID, app.RequestMeta{IP: mfaIP}); err != nil {
		t.Fatal(err)
	}
	if got := e.revokeReason(t, b); got != "user_revoked" {
		t.Errorf("revoked session: reason %q, want user_revoked", got)
	}
	if got := e.revokeReason(t, a); got != "" {
		t.Errorf("caller's session: reason %q, want live", got)
	}
	if _, err := e.byBody(t, b.Refresh); codeOf(err) != domain.CodeSessionInvalid {
		t.Errorf("refresh of the revoked session = %v, want SESSION_INVALID", err)
	}
	audits := e.audits(t, "session.revoke")
	if len(audits) != 1 || audits[0]["session_id"] != b.SessionID.String() || audits[0]["reason"] != "user_revoked" {
		t.Errorf("audits %v, want one for %s", audits, b.SessionID)
	}

	// Again: answered the same, nothing more written.
	if err := e.my.RevokeOne(t.Context(), e.cur(a, "web"), b.SessionID, app.RequestMeta{}); err != nil {
		t.Errorf("revoking again = %v, want nil", err)
	}
	if n := len(e.audits(t, "session.revoke")); n != 1 {
		t.Errorf("%d audits after revoking again, want 1", n)
	}
	if got := e.outboxRows(t); got != rows {
		t.Errorf("outbox rows %d → %d, want no event", rows, got)
	}
	if got := e.version(t, e.user.ID); got != version {
		t.Errorf("version %d → %d, want no move: only the session is locked", version, got)
	}
}

// TestRevokeOneCurrent: the caller may revoke its own session by id.
func TestRevokeOneCurrent(t *testing.T) {
	t.Parallel()
	e := newMySessionsEnv(t)
	a := e.login(t, "web")
	if err := e.my.RevokeOne(t.Context(), e.cur(a, "web"), a.SessionID, app.RequestMeta{}); err != nil {
		t.Fatal(err)
	}
	if got := e.revokeReason(t, a); got != "user_revoked" {
		t.Errorf("reason %q, want user_revoked", got)
	}
}

// TestRevokeOneNotFound: an unknown id and another account's session are the same NOT_FOUND,
// and the other account's session stays live.
func TestRevokeOneNotFound(t *testing.T) {
	t.Parallel()
	e := newMySessionsEnv(t)
	a := e.login(t, "web")
	e.newAccount(t, "other@example.com", false)
	res, err := e.signIn.Password(t.Context(), app.SignInPassword{ClientID: "native", Type: "email", Value: "other@example.com",
		Password: []byte(mfaPassword), IP: mfaIP})
	if err != nil || res.Tokens == nil {
		t.Fatalf("other sign-in = %v, %v", res, err)
	}
	for name, id := range map[string]uuid.UUID{"unknown": uuid.Must(uuid.NewV7()), "another account's": res.Tokens.SessionID} {
		if err := e.my.RevokeOne(t.Context(), e.cur(a, "web"), id, app.RequestMeta{}); codeOf(err) != domain.CodeNotFound {
			t.Errorf("%s session = %v, want NOT_FOUND", name, err)
		}
	}
	if got := e.revokeReason(t, res.Tokens); got != "" {
		t.Errorf("another account's session: reason %q, want live", got)
	}
	if n := len(e.audits(t, "session.revoke")); n != 0 {
		t.Errorf("%d audits, want none", n)
	}
}

func TestRevokeOneOrigin(t *testing.T) {
	t.Parallel()
	e := newMySessionsEnv(t)
	a, b := e.login(t, "web"), e.login(t, "web")
	err := e.my.RevokeOne(t.Context(), e.cur(a, "web"), b.SessionID, app.RequestMeta{Origin: "https://evil.example"})
	if codeOf(err) != domain.CodeOriginNotAllowed {
		t.Fatalf("RevokeOne = %v, want ORIGIN_NOT_ALLOWED", err)
	}
	if got := e.revokeReason(t, b); got != "" {
		t.Errorf("reason %q, want live", got)
	}
	if err := e.my.RevokeOne(t.Context(), e.cur(a, "web"), b.SessionID, app.RequestMeta{Origin: webOrigin}); err != nil {
		t.Errorf("from the client's own origin = %v", err)
	}
}

func TestRevokeOthers(t *testing.T) {
	t.Parallel()
	e := newMySessionsEnv(t)
	a, b, c := e.login(t, "web"), e.login(t, "web"), e.login(t, "native")
	before := e.version(t, e.user.ID)
	rows := e.outboxRows(t)
	n, err := e.my.RevokeOthers(t.Context(), e.cur(a, "web"), app.RequestMeta{IP: mfaIP})
	if err != nil || n != 2 {
		t.Fatalf("RevokeOthers = %d, %v; want 2", n, err)
	}
	for _, s := range []*app.SignedIn{b, c} {
		if got := e.revokeReason(t, s); got != "user_revoked" {
			t.Errorf("session %s: reason %q, want user_revoked", s.SessionID, got)
		}
	}
	if got := e.revokeReason(t, a); got != "" {
		t.Errorf("caller's session: reason %q, want live", got)
	}
	audits := e.audits(t, "session.revoke_others")
	if len(audits) != 1 || audits[0]["count"] != float64(2) || audits[0]["outcome"] != "success" {
		t.Errorf("audits %v, want one with count 2", audits)
	}
	if got := e.outboxRows(t); got != rows {
		t.Errorf("outbox rows %d → %d, want no event", rows, got)
	}
	if after := e.version(t, e.user.ID); after != before+1 {
		t.Errorf("version %d → %d, want one step for the account lock", before, after)
	}
}

// TestRevokeOthersCurrentGone: a caller whose own session was revoked meanwhile is TOKEN_INVALID
// and revokes nothing.
func TestRevokeOthersCurrentGone(t *testing.T) {
	t.Parallel()
	e := newMySessionsEnv(t)
	a, b := e.login(t, "web"), e.login(t, "web")
	if err := e.my.RevokeOne(t.Context(), e.cur(b, "web"), a.SessionID, app.RequestMeta{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.my.RevokeOthers(t.Context(), e.cur(a, "web"), app.RequestMeta{}); codeOf(err) != domain.CodeTokenInvalid {
		t.Errorf("RevokeOthers = %v, want TOKEN_INVALID", err)
	}
	if got := e.revokeReason(t, b); got != "" {
		t.Errorf("other session: reason %q, want live", got)
	}
	if _, err := e.my.RevokeOthers(t.Context(), e.cur(a, "web"), app.RequestMeta{Origin: "https://evil.example"}); codeOf(err) != domain.CodeOriginNotAllowed {
		t.Errorf("foreign origin = %v, want ORIGIN_NOT_ALLOWED", err)
	}
}

// TestRevokeOthersStatusRaced: an account deleted, suspended or banned after the middleware read
// its status is refused under the lock (TOKEN_INVALID, ACCOUNT_RESTRICTED) and revokes nothing.
func TestRevokeOthersStatusRaced(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		status string
		code   domain.Code
	}{
		{"deleted", domain.CodeTokenInvalid},
		{"suspended", domain.CodeAccountRestricted},
		{"banned", domain.CodeAccountRestricted},
	} {
		t.Run(tt.status, func(t *testing.T) {
			t.Parallel()
			e := newMySessionsEnv(t)
			a, b := e.login(t, "web"), e.login(t, "web")
			e.exec(t, "UPDATE accounts SET status = ?, status_reason = CASE WHEN ? = 'deleted' THEN NULL ELSE 'abuse' END WHERE id = ?",
				tt.status, tt.status, e.user.ID)
			if _, err := e.my.RevokeOthers(t.Context(), e.cur(a, "web"), app.RequestMeta{}); codeOf(err) != tt.code {
				t.Fatalf("RevokeOthers = %v, want %s", err, tt.code)
			}
			if got := e.revokeReason(t, b); got != "" {
				t.Errorf("other session: reason %q, want live", got)
			}
			if audits := e.audits(t, "session.revoke_others"); len(audits) != 0 {
				t.Errorf("audits %v, want none", audits)
			}
		})
	}
}

func TestNewMySessionsRefuses(t *testing.T) {
	t.Parallel()
	if _, err := app.NewMySessions(app.MySessionsDeps{}, app.MySessionsOptions{Grace: refreshGrace}); err == nil {
		t.Error("NewMySessions without dependencies: nil error")
	}
}

// signOut signs out with cmd and returns the error.
func (e *mySessionsEnv) signOut(t *testing.T, cmd app.SignOutCommand) error {
	t.Helper()
	return e.my.SignOut(t.Context(), cmd)
}

func TestSignOutBearer(t *testing.T) {
	t.Parallel()
	e := newMySessionsEnv(t)
	a, b := e.login(t, "native"), e.login(t, "native")
	cur := e.cur(a, "native")
	version := e.version(t, e.user.ID)
	if err := e.signOut(t, app.SignOutCommand{Current: &cur, Meta: app.RequestMeta{IP: mfaIP}}); err != nil {
		t.Fatal(err)
	}
	if got := e.revokeReason(t, a); got != "signed_out" {
		t.Errorf("signed-out session: reason %q, want signed_out", got)
	}
	if got := e.revokeReason(t, b); got != "" {
		t.Errorf("other session: reason %q, want live", got)
	}
	if _, err := e.byBody(t, a.Refresh); codeOf(err) != domain.CodeSessionInvalid {
		t.Errorf("refresh after sign-out = %v, want SESSION_INVALID", err)
	}
	audits := e.audits(t, "session.sign_out")
	if len(audits) != 1 || audits[0]["via"] != "access_token" || audits[0]["session_id"] != a.SessionID.String() {
		t.Errorf("audits %v, want one via access_token", audits)
	}
	if got := e.version(t, e.user.ID); got != version {
		t.Errorf("version %d → %d, want no move", version, got)
	}
	// Again: nil, nothing more written.
	if err := e.signOut(t, app.SignOutCommand{Current: &cur}); err != nil {
		t.Errorf("signing out again = %v, want nil", err)
	}
	if n := len(e.audits(t, "session.sign_out")); n != 1 {
		t.Errorf("%d audits after signing out again, want 1", n)
	}
}

// TestSignOutBearerWins: with both an access token and a cookie, the token's session is the one
// signed out.
func TestSignOutBearerWins(t *testing.T) {
	t.Parallel()
	e := newMySessionsEnv(t)
	a, b := e.login(t, "web"), e.login(t, "web")
	cur := e.cur(a, "web")
	if err := e.signOut(t, app.SignOutCommand{Current: &cur, Cookie: b.Refresh, Meta: app.RequestMeta{Origin: webOrigin}}); err != nil {
		t.Fatal(err)
	}
	if e.revokeReason(t, a) != "signed_out" || e.revokeReason(t, b) != "" {
		t.Errorf("reasons %q, %q; want signed_out and live", e.revokeReason(t, a), e.revokeReason(t, b))
	}
}

func TestSignOutCookie(t *testing.T) {
	t.Parallel()
	e := newMySessionsEnv(t)
	a, b := e.login(t, "web"), e.login(t, "web")
	if err := e.signOut(t, app.SignOutCommand{Cookie: a.Refresh, Meta: app.RequestMeta{Origin: webOrigin, IP: mfaIP}}); err != nil {
		t.Fatal(err)
	}
	if e.revokeReason(t, a) != "signed_out" || e.revokeReason(t, b) != "" {
		t.Errorf("reasons %q, %q; want signed_out and live", e.revokeReason(t, a), e.revokeReason(t, b))
	}
	if _, err := e.byCookie(t, a.Refresh, webOrigin); codeOf(err) != domain.CodeSessionInvalid {
		t.Errorf("refresh after sign-out = %v, want SESSION_INVALID", err)
	}
	audits := e.audits(t, "session.sign_out")
	if len(audits) != 1 || audits[0]["via"] != "refresh_cookie" || audits[0]["session_id"] != a.SessionID.String() {
		t.Errorf("audits %v, want one via refresh_cookie", audits)
	}
	// The cookie of a session signed out already: nil, nothing more written.
	if err := e.signOut(t, app.SignOutCommand{Cookie: a.Refresh, Meta: app.RequestMeta{Origin: webOrigin}}); err != nil {
		t.Errorf("signing out again = %v, want nil", err)
	}
	if n := len(e.audits(t, "session.sign_out")); n != 1 {
		t.Errorf("%d audits, want 1", n)
	}
}

// TestSignOutNoSession: an unknown cookie, and neither token nor cookie, are SESSION_INVALID.
func TestSignOutNoSession(t *testing.T) {
	t.Parallel()
	e := newMySessionsEnv(t)
	a := e.login(t, "web")
	for name, cmd := range map[string]app.SignOutCommand{
		"unknown cookie": {Cookie: []byte("not-a-token"), Meta: app.RequestMeta{Origin: webOrigin}},
		"nothing":        {},
	} {
		if err := e.signOut(t, cmd); codeOf(err) != domain.CodeSessionInvalid {
			t.Errorf("%s = %v, want SESSION_INVALID", name, err)
		}
	}
	if got := e.revokeReason(t, a); got != "" {
		t.Errorf("reason %q, want live", got)
	}
}

// TestSignOutOrigin: an Origin that is not the session's client's own signs nothing out.
func TestSignOutOrigin(t *testing.T) {
	t.Parallel()
	e := newMySessionsEnv(t)
	a := e.login(t, "web")
	cur := e.cur(a, "web")
	for name, cmd := range map[string]app.SignOutCommand{
		"cookie": {Cookie: a.Refresh, Meta: app.RequestMeta{Origin: "https://secure.example.com"}},
		"bearer": {Current: &cur, Meta: app.RequestMeta{Origin: "https://secure.example.com"}},
	} {
		if err := e.signOut(t, cmd); codeOf(err) != domain.CodeOriginNotAllowed {
			t.Errorf("%s = %v, want ORIGIN_NOT_ALLOWED", name, err)
		}
	}
	if got := e.revokeReason(t, a); got != "" {
		t.Errorf("reason %q, want live", got)
	}
}

// TestSignOutRacesRefresh: a sign-out with a token a refresh has just rotated still ends the
// session, and neither token refreshes after it; racing the two ends the same way.
func TestSignOutRacesRefresh(t *testing.T) {
	t.Parallel()
	e := newMySessionsEnv(t)
	a := e.login(t, "web")
	out, err := e.byCookie(t, a.Refresh, webOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.signOut(t, app.SignOutCommand{Cookie: a.Refresh, Meta: app.RequestMeta{Origin: webOrigin}}); err != nil {
		t.Fatalf("sign-out with the rotated token = %v", err)
	}
	if got := e.revokeReason(t, a); got != "signed_out" {
		t.Errorf("reason %q, want signed_out", got)
	}
	if _, err := e.byCookie(t, out.Refresh, webOrigin); codeOf(err) != domain.CodeSessionInvalid {
		t.Errorf("refresh with the successor = %v, want SESSION_INVALID", err)
	}

	b := e.login(t, "web")
	done := make(chan error, 1)
	go func() {
		_, err := e.refresh.Refresh(t.Context(), app.RefreshCommand{Token: b.Refresh, Transport: app.RefreshByCookie, Origin: webOrigin})
		done <- err
	}()
	if err := e.signOut(t, app.SignOutCommand{Cookie: b.Refresh, Meta: app.RequestMeta{Origin: webOrigin}}); err != nil {
		t.Fatalf("racing sign-out = %v", err)
	}
	if err := <-done; err != nil && codeOf(err) != domain.CodeSessionInvalid {
		t.Fatalf("racing refresh = %v", err)
	}
	if got := e.revokeReason(t, b); got != "signed_out" {
		t.Errorf("after the race: reason %q, want signed_out", got)
	}
}

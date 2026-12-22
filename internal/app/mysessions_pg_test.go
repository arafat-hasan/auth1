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

func TestNewMySessionsRefuses(t *testing.T) {
	t.Parallel()
	if _, err := app.NewMySessions(app.MySessionsDeps{}, app.MySessionsOptions{Grace: refreshGrace}); err == nil {
		t.Error("NewMySessions without dependencies: nil error")
	}
}

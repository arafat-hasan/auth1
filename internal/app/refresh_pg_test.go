package app_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// The refresh tests run on newMFAEnv's database and repositories. Each signs in an account
// without TOTP (refreshEmail) on a client, then refreshes its token. Stored times and the grace
// window are the database's now(); tests back-date rows rather than move the fake clock.

const (
	refreshEmail = "refresh@example.org"
	refreshGrace = 10 * time.Second
	webOrigin    = "https://web.example.com"
)

// refreshClients are signInClients with their origins.
var refreshClients = map[string]app.RefreshClient{
	"web":    {ID: "web", Audience: "https://web.example.com", AllowedRoles: []string{"member"}, Origins: []string{webOrigin}},
	"native": {ID: "native", Audience: "https://app.example.com", AllowedRoles: []string{"member"}, BodyTransport: true},
	"secure": {ID: "secure", Audience: "https://secure.example.com", AllowedRoles: []string{"member"}, Origins: []string{"https://secure.example.com"}},
	"admin":  {ID: "admin", Audience: "https://admin.example.com", AllowedRoles: []string{"admin"}, Origins: []string{"https://admin.example.com"}},
}

type refreshEnv struct {
	*mfaEnv
	refresh  *app.Refresh
	access   *syncAccess
	sessions *postgres.Sessions
	rdeps    app.RefreshDeps
	ropts    app.RefreshOptions
	user     account.Account
}

func newRefreshEnv(t *testing.T) *refreshEnv {
	t.Helper()
	e := &refreshEnv{mfaEnv: newMFAEnv(t), access: &syncAccess{}}
	e.sessions = postgres.NewSessions(e.db, e.fc)
	e.rdeps = app.RefreshDeps{UnitOfWork: e.uow, Sessions: e.sessions, Accounts: e.repo, Access: e.access,
		Audit: e.audit, Metrics: e.metrics, Rand: rand.Reader, Clock: e.clock, Logger: slog.New(slog.NewTextHandler(e.logs, nil))}
	e.ropts = app.RefreshOptions{Clients: refreshClients, Grace: refreshGrace, IdleTTL: 168 * time.Hour}
	var err error
	if e.refresh, err = app.NewRefresh(e.rdeps, e.ropts); err != nil {
		t.Fatal(err)
	}
	id := e.newAccount(t, refreshEmail, false)
	if e.user, err = e.repo.Get(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	return e
}

// login signs the account in on client and returns the tokens.
func (e *refreshEnv) login(t *testing.T, client string) *app.SignedIn {
	t.Helper()
	res, err := e.signIn.Password(t.Context(), app.SignInPassword{ClientID: client, Type: "email", Value: refreshEmail,
		Password: flow.Secret(mfaPassword), IP: mfaIP})
	if err != nil {
		t.Fatal(err)
	}
	if res.Tokens == nil {
		t.Fatalf("sign-in on %s: a step, not tokens", client)
	}
	return res.Tokens
}

// byCookie refreshes tok as a browser would, from origin.
func (e *refreshEnv) byCookie(t *testing.T, tok session.Secret, origin string) (app.Refreshed, error) {
	t.Helper()
	return e.refresh.Refresh(t.Context(), app.RefreshCommand{Token: tok, Transport: app.RefreshByCookie, Origin: origin, IP: mfaIP})
}

// byBody refreshes tok as a native client would.
func (e *refreshEnv) byBody(t *testing.T, tok session.Secret) (app.Refreshed, error) {
	t.Helper()
	return e.refresh.Refresh(t.Context(), app.RefreshCommand{Token: tok, Transport: app.RefreshByBody, IP: mfaIP})
}

func tokenHash(tok session.Secret) []byte {
	h := sha256.Sum256(tok)
	return h[:]
}

// rotated reports whether the token is stored and rotated, read as superuser.
func (e *refreshEnv) rotated(t *testing.T, tok session.Secret) bool {
	t.Helper()
	var rotated bool
	if err := e.su.QueryRowContext(t.Context(), "SELECT rotated_at IS NOT NULL FROM refresh_tokens WHERE token_hash = ?",
		tokenHash(tok)).Scan(&rotated); err != nil {
		t.Fatalf("token row: %v", err)
	}
	return rotated
}

// revokeReason is the session's revoke_reason, empty while live.
func (e *refreshEnv) revokeReason(t *testing.T, s *app.SignedIn) string {
	t.Helper()
	var reason *string
	if err := e.su.QueryRowContext(t.Context(), "SELECT revoke_reason FROM sessions WHERE id = ?", s.SessionID).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if reason == nil {
		return ""
	}
	return *reason
}

func (e *refreshEnv) lastGrant(t *testing.T) app.AccessGrant {
	t.Helper()
	e.access.mu.Lock()
	defer e.access.mu.Unlock()
	if len(e.access.grants) == 0 {
		t.Fatal("no access token issued")
	}
	return e.access.grants[len(e.access.grants)-1]
}

func (e *refreshEnv) grants() int {
	e.access.mu.Lock()
	defer e.access.mu.Unlock()
	return len(e.access.grants)
}

func TestNewRefreshRefuses(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	cases := map[string]func(*app.RefreshDeps, *app.RefreshOptions){
		"no unit of work": func(d *app.RefreshDeps, _ *app.RefreshOptions) { d.UnitOfWork = nil },
		"no sessions":     func(d *app.RefreshDeps, _ *app.RefreshOptions) { d.Sessions = nil },
		"no accounts":     func(d *app.RefreshDeps, _ *app.RefreshOptions) { d.Accounts = nil },
		"no access":       func(d *app.RefreshDeps, _ *app.RefreshOptions) { d.Access = nil },
		"no audit":        func(d *app.RefreshDeps, _ *app.RefreshOptions) { d.Audit = nil },
		"no rand":         func(d *app.RefreshDeps, _ *app.RefreshOptions) { d.Rand = nil },
		"no clock":        func(d *app.RefreshDeps, _ *app.RefreshOptions) { d.Clock = nil },
		"no logger":       func(d *app.RefreshDeps, _ *app.RefreshOptions) { d.Logger = nil },
		"grace zero":      func(_ *app.RefreshDeps, o *app.RefreshOptions) { o.Grace = 0 },
		"grace over 60s":  func(_ *app.RefreshDeps, o *app.RefreshOptions) { o.Grace = 61 * time.Second },
		"idle zero":       func(_ *app.RefreshDeps, o *app.RefreshOptions) { o.IdleTTL = 0 },
	}
	for name, change := range cases {
		d, o := e.rdeps, e.ropts
		change(&d, &o)
		if _, err := app.NewRefresh(d, o); err == nil {
			t.Errorf("%s: NewRefresh succeeded", name)
		}
	}
}

func TestRefreshRotates(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	s := e.login(t, "web")
	e.exec(t, "UPDATE sessions SET last_used_at = now() - interval '1 hour', idle_expires_at = now() + interval '1 hour' WHERE id = ?", s.SessionID)

	out, err := e.byCookie(t, s.Refresh, webOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(out.Refresh, s.Refresh) || len(out.Refresh) != 43 {
		t.Errorf("successor %d bytes, equal to the old one: %t", len(out.Refresh), bytes.Equal(out.Refresh, s.Refresh))
	}
	if out.SessionID != s.SessionID || out.Status != account.StatusActive || out.BodyTransport || out.Access.Restricted {
		t.Errorf("refreshed = %v, restricted %t, body %t", out, out.Access.Restricted, out.BodyTransport)
	}
	if d := out.RefreshMaxAge - 720*time.Hour; d < -time.Minute || d > time.Minute {
		t.Errorf("RefreshMaxAge = %v, want the time to the absolute expiry (about 720h)", out.RefreshMaxAge)
	}
	if want := out.Access.ExpiresAt.Sub(e.clock.Now()); out.ExpiresIn != want {
		t.Errorf("ExpiresIn = %v, want %v", out.ExpiresIn, want)
	}
	if !e.rotated(t, s.Refresh) || e.rotated(t, out.Refresh) {
		t.Error("want the old token rotated and the successor current")
	}
	var recent, idleMoved bool
	if err := e.su.QueryRowContext(t.Context(), "SELECT last_used_at > now() - interval '1 minute', idle_expires_at > now() + interval '167 hours' FROM sessions WHERE id = ?",
		s.SessionID).Scan(&recent, &idleMoved); err != nil {
		t.Fatal(err)
	}
	if !recent || !idleMoved {
		t.Errorf("last_used_at touched %t, idle expiry moved %t", recent, idleMoved)
	}
	g := e.lastGrant(t)
	if g.SessionID != s.SessionID || g.ClientID != "web" || g.Status != account.StatusActive || g.Audience != "https://web.example.com" {
		t.Errorf("grant = %+v", g)
	}
	// The successor rotates in turn.
	if _, err := e.byCookie(t, out.Refresh, webOrigin); err != nil {
		t.Errorf("refresh with the successor: %v", err)
	}
}

func TestRefreshUnknownToken(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	_, err := e.byCookie(t, session.Secret("not-a-token-anyone-holds"), webOrigin)
	wantCode(t, err, domain.CodeSessionInvalid)
}

func TestRefreshRevokedOrExpired(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	for name, set := range map[string]string{
		"revoked":         "revoked_at = now(), revoke_reason = 'operator'",
		"idle expired":    "idle_expires_at = now() - interval '1 second'",
		"absolute passed": "absolute_expires_at = now() - interval '1 second', idle_expires_at = now() - interval '1 second'",
	} {
		s := e.login(t, "web")
		e.exec(t, "UPDATE sessions SET "+set+" WHERE id = ?", s.SessionID)
		before := e.grants()
		_, err := e.byCookie(t, s.Refresh, webOrigin)
		wantCode(t, err, domain.CodeSessionInvalid)
		if e.rotated(t, s.Refresh) || e.grants() != before {
			t.Errorf("%s: the token rotated or an access token was issued", name)
		}
	}
}

func TestRefreshAfterRevocation(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	s := e.login(t, "web")
	e.do(t, func(ctx context.Context) error {
		if _, err := e.sessions.LockSession(ctx, e.user.ID, s.SessionID); err != nil {
			return err
		}
		_, err := e.sessions.Revoke(ctx, s.SessionID, session.RevokeSignedOut)
		return err
	})
	_, err := e.byCookie(t, s.Refresh, webOrigin)
	wantCode(t, err, domain.CodeSessionInvalid)
}

func TestRefreshRestrictedStatus(t *testing.T) {
	t.Parallel()
	for _, status := range []account.Status{account.StatusBanned, account.StatusSuspended} {
		t.Run(string(status), func(t *testing.T) {
			t.Parallel()
			e := newRefreshEnv(t)
			s := e.login(t, "web")
			e.exec(t, "UPDATE accounts SET status = ?, status_reason = 'abuse', status_changed_at = now() WHERE id = ?", status, e.user.ID)

			out, err := e.byCookie(t, s.Refresh, webOrigin)
			if err != nil {
				t.Fatal(err)
			}
			if out.Status != status || !out.Access.Restricted {
				t.Errorf("status %s, restricted %t; want %s, restricted", out.Status, out.Access.Restricted, status)
			}
			if g := e.lastGrant(t); g.Status != status {
				t.Errorf("grant status %s, want %s: the status must be read now", g.Status, status)
			}
			if e.revokeReason(t, s) != "" {
				t.Error("a restricted account's session was revoked")
			}
		})
	}
}

func TestRefreshDeletedAccount(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	s := e.login(t, "web")
	e.exec(t, "UPDATE accounts SET status = 'deleted', status_changed_at = now() WHERE id = ?", e.user.ID)
	before := e.grants()
	_, err := e.byCookie(t, s.Refresh, webOrigin)
	wantCode(t, err, domain.CodeSessionInvalid)
	if r := e.revokeReason(t, s); r != string(session.RevokeAccountDeleted) {
		t.Errorf("revoke_reason = %q, want account_deleted", r)
	}
	if e.rotated(t, s.Refresh) || e.grants() != before {
		t.Error("the token rotated or an access token was issued")
	}
	if a := e.audits(t, "session.revoke"); len(a) != 1 || a[0]["reason"] != "account_deleted" || a[0]["session_id"] != s.SessionID.String() {
		t.Errorf("audit = %v", a)
	}
}

func TestRefreshRolesRemoved(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	s := e.login(t, "web")
	e.exec(t, "DELETE FROM account_roles WHERE account_id = ?", e.user.ID)
	_, err := e.byCookie(t, s.Refresh, webOrigin)
	wantCode(t, err, domain.CodeSessionInvalid)
	if r := e.revokeReason(t, s); r != string(session.RevokeRolesRemoved) {
		t.Errorf("revoke_reason = %q, want roles_removed", r)
	}
	if e.rotated(t, s.Refresh) {
		t.Error("the token rotated")
	}
}

func TestRefreshTransportMismatch(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	web, native := e.login(t, "web"), e.login(t, "native")
	_, err := e.byBody(t, web.Refresh)
	wantCode(t, err, domain.CodeSessionInvalid)
	_, err = e.byCookie(t, native.Refresh, webOrigin)
	wantCode(t, err, domain.CodeSessionInvalid)
	if e.rotated(t, web.Refresh) || e.rotated(t, native.Refresh) || e.revokeReason(t, web) != "" || e.revokeReason(t, native) != "" {
		t.Error("a mismatched presentation rotated or revoked")
	}
	if out, err := e.byBody(t, native.Refresh); err != nil || !out.BodyTransport {
		t.Errorf("native by body: %v, body transport %t", err, out.BodyTransport)
	}

	// A client no longer configured.
	o := e.ropts
	o.Clients = map[string]app.RefreshClient{"native": refreshClients["native"]}
	r, err := app.NewRefresh(e.rdeps, o)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.Refresh(t.Context(), app.RefreshCommand{Token: web.Refresh, Transport: app.RefreshByCookie, Origin: webOrigin})
	wantCode(t, err, domain.CodeSessionInvalid)
}

func TestRefreshClientOrigin(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	s := e.login(t, "web")
	for _, origin := range []string{"https://secure.example.com", "", "https://web.example.com.evil.test"} {
		_, err := e.byCookie(t, s.Refresh, origin)
		wantCode(t, err, domain.CodeOriginNotAllowed)
	}
	if e.rotated(t, s.Refresh) || e.revokeReason(t, s) != "" {
		t.Error("a refused origin rotated or revoked")
	}
}

func TestRefreshLogsNoSecrets(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	s := e.login(t, "web")
	out, err := e.byCookie(t, s.Refresh, webOrigin)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, "UPDATE accounts SET status = 'deleted', status_changed_at = now() WHERE id = ?", e.user.ID)
	_, _ = e.byCookie(t, out.Refresh, webOrigin)
	assertNoRefreshSecrets(t, e, fmt.Sprint(out)+fmt.Sprintf("%#v %+v", out, out), s.Refresh, out.Refresh)
}

// assertNoRefreshSecrets fails when the logs, the audit rows or extra hold a token, its hash in
// hex or base64, or the access token.
func assertNoRefreshSecrets(t *testing.T, e *refreshEnv, extra string, tokens ...session.Secret) {
	t.Helper()
	var audit strings.Builder
	rows, err := e.su.QueryContext(t.Context(), "SELECT coalesce(details::text, '') FROM auth_audit")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			t.Fatal(err)
		}
		audit.WriteString(d)
	}
	haystack := e.logs.String() + audit.String() + extra
	for _, tok := range tokens {
		h := tokenHash(tok)
		for _, needle := range []string{string(tok), hex.EncodeToString(h), base64.StdEncoding.EncodeToString(h), base64.RawURLEncoding.EncodeToString(h)} {
			if strings.Contains(haystack, needle) {
				t.Errorf("a refresh secret %q… was written", needle[:8])
			}
		}
	}
	e.access.mu.Lock()
	defer e.access.mu.Unlock()
	if strings.Contains(extra, "jwt:") {
		t.Error("the access token was formatted")
	}
}

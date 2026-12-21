package app_test

import (
	"bytes"
	"errors"
	"sync"
	"testing"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// tokenCount is how many refresh tokens the session has stored.
func (e *refreshEnv) tokenCount(t *testing.T, s *app.SignedIn) int {
	t.Helper()
	var n int
	if err := e.su.QueryRowContext(t.Context(), "SELECT count(*) FROM refresh_tokens WHERE session_id = ?", s.SessionID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// backdate moves the token's rotation to seconds before the database's now(), leaving its
// stored successor as it is (the erasure job has not run).
func (e *refreshEnv) backdate(t *testing.T, tok session.Secret, seconds float64) {
	t.Helper()
	e.exec(t, "UPDATE refresh_tokens SET rotated_at = now() - ? * interval '1 second' WHERE token_hash = ?", seconds, tokenHash(tok))
}

// pastGrace is a second beyond refreshGrace.
var pastGrace = refreshGrace.Seconds() + 1

func TestRefreshGraceSameSuccessor(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	s := e.login(t, "web")
	first, err := e.byCookie(t, s.Refresh, webOrigin)
	if err != nil {
		t.Fatal(err)
	}
	before := e.grants()
	again, err := e.byCookie(t, s.Refresh, webOrigin)
	if err != nil {
		t.Fatalf("the rotated token within the grace window: %v", err)
	}
	if !bytes.Equal(again.Refresh, first.Refresh) {
		t.Error("within the grace window the answer must be the successor already issued")
	}
	if e.grants() != before+1 || e.tokenCount(t, s) != 2 {
		t.Errorf("grants %d → %d, tokens %d; want one new access token and nothing stored", before, e.grants(), e.tokenCount(t, s))
	}
	if e.rotated(t, first.Refresh) {
		t.Error("the successor was rotated by a grace answer")
	}

	// The status is still read now: a ban inside the window gives a restricted token.
	e.exec(t, "UPDATE accounts SET status = 'banned', status_reason = 'abuse', status_changed_at = now() WHERE id = ?", e.user.ID)
	banned, err := e.byCookie(t, s.Refresh, webOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if banned.Status != account.StatusBanned || !banned.Access.Restricted || !bytes.Equal(banned.Refresh, first.Refresh) {
		t.Errorf("after a ban: status %s, restricted %t, same successor %t", banned.Status, banned.Access.Restricted, bytes.Equal(banned.Refresh, first.Refresh))
	}
}

func TestRefreshGraceChain(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	s := e.login(t, "web")
	first, err := e.byCookie(t, s.Refresh, webOrigin)
	if err != nil {
		t.Fatal(err)
	}
	second, err := e.byCookie(t, first.Refresh, webOrigin)
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.byCookie(t, s.Refresh, webOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Refresh, second.Refresh) {
		t.Error("the chain walk must answer the newest token")
	}

	// A step of the chain rotated outside the window: reuse.
	e.backdate(t, first.Refresh, pastGrace)
	_, err = e.byCookie(t, s.Refresh, webOrigin)
	wantCode(t, err, domain.CodeSessionInvalid)
	if r := e.revokeReason(t, s); r != string(session.RevokeRefreshReuse) {
		t.Errorf("revoke_reason = %q, want refresh_reuse", r)
	}
}

func TestRefreshReuseRevokes(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	s := e.login(t, "web")
	first, err := e.byCookie(t, s.Refresh, webOrigin)
	if err != nil {
		t.Fatal(err)
	}
	e.backdate(t, s.Refresh, pastGrace)
	before := e.grants()
	_, err = e.byCookie(t, s.Refresh, webOrigin)
	wantCode(t, err, domain.CodeSessionInvalid)
	if r := e.revokeReason(t, s); r != string(session.RevokeRefreshReuse) {
		t.Errorf("revoke_reason = %q, want refresh_reuse", r)
	}
	if e.grants() != before {
		t.Error("reuse issued an access token")
	}
	a := e.audits(t, "refresh_reuse")
	if len(a) != 1 || a[0]["session_id"] != s.SessionID.String() || a[0]["outcome"] != "failure" {
		t.Errorf("audit = %v", a)
	}
	var client string
	if err := e.su.QueryRowContext(t.Context(), "SELECT client_id FROM auth_audit WHERE action = 'refresh_reuse'").Scan(&client); err != nil || client != "web" {
		t.Errorf("audit client = %q (%v), want web", client, err)
	}
	// Both the old token and its successor are refused now.
	_, err = e.byCookie(t, first.Refresh, webOrigin)
	wantCode(t, err, domain.CodeSessionInvalid)
	_, err = e.byCookie(t, s.Refresh, webOrigin)
	wantCode(t, err, domain.CodeSessionInvalid)
	assertNoRefreshSecrets(t, e, "", s.Refresh, first.Refresh)
}

// I-13: the refresh path ignores a stored successor once the window has passed, whether or not
// the erasure job has run.
func TestRefreshPastWindowIgnoresStoredSuccessor(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	s := e.login(t, "native")
	if _, err := e.byBody(t, s.Refresh); err != nil {
		t.Fatal(err)
	}
	e.backdate(t, s.Refresh, pastGrace)
	var stored bool
	if err := e.su.QueryRowContext(t.Context(), "SELECT successor_enc IS NOT NULL FROM refresh_tokens WHERE token_hash = ?",
		tokenHash(s.Refresh)).Scan(&stored); err != nil || !stored {
		t.Fatalf("successor stored %t (%v): the test needs it still there", stored, err)
	}
	_, err := e.byBody(t, s.Refresh)
	wantCode(t, err, domain.CodeSessionInvalid)
	if r := e.revokeReason(t, s); r != string(session.RevokeRefreshReuse) {
		t.Errorf("revoke_reason = %q, want refresh_reuse", r)
	}
}

func TestRefreshSuccessorChainNotReuse(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	s := e.login(t, "web")
	first, err := e.byCookie(t, s.Refresh, webOrigin)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, "DELETE FROM refresh_tokens WHERE token_hash = ?", tokenHash(first.Refresh))
	_, err = e.byCookie(t, s.Refresh, webOrigin)
	if err == nil || !errors.Is(err, postgres.ErrSuccessorChain) {
		t.Fatalf("err = %v, want ErrSuccessorChain", err)
	}
	var de *domain.Error
	if errors.As(err, &de) {
		t.Errorf("a broken chain answered %s; it is a fault, not a refusal", de.Code)
	}
	if r := e.revokeReason(t, s); r != "" {
		t.Errorf("a broken chain revoked the session (%s)", r)
	}
	if a := e.audits(t, "refresh_reuse"); len(a) != 0 {
		t.Errorf("a broken chain was audited as reuse: %v", a)
	}
}

// I-3: two refreshes of one current token at once rotate it once; both get the same successor.
func TestRefreshConcurrentRotatesOnce(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	s := e.login(t, "web")
	var (
		wg   sync.WaitGroup
		outs [2]app.Refreshed
		errs [2]error
	)
	for i := range 2 {
		wg.Go(func() { outs[i], errs[i] = e.byCookie(t, s.Refresh, webOrigin) })
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("refresh %d: %v", i, err)
		}
	}
	if !bytes.Equal(outs[0].Refresh, outs[1].Refresh) {
		t.Error("two concurrent refreshes got different successors")
	}
	if n := e.tokenCount(t, s); n != 2 {
		t.Errorf("tokens stored = %d, want 2: the token must rotate once", n)
	}
	if e.revokeReason(t, s) != "" {
		t.Error("two tabs refreshing at once signed the session out")
	}
}

package app_test

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

func (e *controlEnv) revokeSessions(t *testing.T, key string, id uuid.UUID) result {
	t.Helper()
	var r result
	var err error
	if r.resp, err = e.ctl.RevokeSessions(t.Context(), write(key, "x"), id, r.empty); err != nil {
		t.Fatalf("RevokeSessions: %v", err)
	}
	return r
}

// TestRevokeSessions: every session is revoked, with one event, one notice and one audit entry; a
// replay does nothing more.
func TestRevokeSessions(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	id := e.user.ID
	a, b := e.login(t, "web"), e.login(t, "native")
	for range 2 {
		if r := e.revokeSessions(t, "k", id); r.err != nil || r.resp.Status != 204 {
			t.Fatalf("answer %v, %v; want 204", r.resp, r.err)
		}
	}
	if e.revokeReason(t, a) != "service_revoked" || e.revokeReason(t, b) != "service_revoked" {
		t.Errorf("sessions %q and %q, want both service_revoked", e.revokeReason(t, a), e.revokeReason(t, b))
	}
	ev := e.events(t, id, app.EventSessionsRevoked)
	want := map[string]any{"account_id": id.String(), "reason": "service_revoked", "count": float64(2), "actor": ctlActor}
	if len(ev) != 1 || !cmp.Equal(want, ev[0].Data) || len(e.allEvents(t, id)) != 1 {
		t.Errorf("events %v, want one: %v", ev, want)
	}
	wantNotice := []map[string]any{{"reason": "service_revoked", "occurred_at": e.clock.Now().Format(time.RFC3339)}}
	if diff := cmp.Diff(wantNotice, e.notices(t, "notice_sessions_revoked")); diff != "" {
		t.Errorf("notices (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]map[string]any{{"outcome": "success", "sessions_revoked": float64(2)}},
		e.audits(t, "account.revoke_sessions")); diff != "" {
		t.Errorf("audit (-want +got):\n%s", diff)
	}
}

// TestRevokeSessionsNone: with no live session, on an active, pending or deleted account, the answer is still
// 204, audited, and nobody is told of a revocation that did not happen.
func TestRevokeSessionsNone(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	for _, s := range []account.Status{account.StatusActive, account.StatusPending, account.StatusDeleted} {
		id := e.newAccount(t, string(s)+"@example.org", false)
		e.put(t, id, s)
		if r := e.revokeSessions(t, string(s), id); r.err != nil || r.resp.Status != 204 || len(e.allEvents(t, id)) != 0 {
			t.Errorf("%s: %v, %v, events %v; want 204 and none", s, r.resp, r.err, e.allEvents(t, id))
		}
	}
	if n := e.notices(t, "notice_sessions_revoked"); len(n) != 0 {
		t.Errorf("notices %v, want none", n)
	}
	a := e.audits(t, "account.revoke_sessions")
	if len(a) != 3 || a[0]["sessions_revoked"] != float64(0) || a[0]["outcome"] != "success" {
		t.Errorf("audits %v, want three with count 0", a)
	}
	if r := e.revokeSessions(t, "gone", uuid.New()); codeOf(r.err) != domain.CodeNotFound {
		t.Errorf("unknown account: %v, want NOT_FOUND", r.err)
	}
}

// TestRevokeSessionsNoRecipient: an account the notice cannot reach still loses its sessions; the
// audit says the notice was skipped.
func TestRevokeSessionsNoRecipient(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	s := e.login(t, "web")
	e.exec(t, "UPDATE identifiers SET retired_at = now() WHERE account_id = ?", e.user.ID)
	e.revokeSessions(t, "k", e.user.ID)
	if e.revokeReason(t, s) != "service_revoked" {
		t.Error("the session is live")
	}
	if a := e.audits(t, "account.revoke_sessions"); len(a) != 1 || a[0]["notice_skipped"] != string(app.NoticeNoRecipient) {
		t.Errorf("audit %v, want notice_skipped", a)
	}
}

// gatedAccess stops the first token issued at the gate: a refresh issues last in its transaction,
// with its session locked and its token rotated.
type gatedAccess struct {
	app.AccessIssuer
	*gate
}

func (a gatedAccess) Issue(g app.AccessGrant) (app.AccessToken, error) {
	a.pass()
	return a.AccessIssuer.Issue(g)
}

// TestRevokeSessionsRacesRefresh: whichever of a refresh and the revocation locks the session
// first, the other waits for it, and no refresh token works once the revocation has answered.
func TestRevokeSessionsRacesRefresh(t *testing.T) {
	t.Parallel()
	for _, refreshFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("refresh first %t", refreshFirst), func(t *testing.T) {
			t.Parallel()
			e := newControlEnv(t)
			s := e.login(t, "native")
			g := newGate(t)
			if refreshFirst {
				e.rdeps.Access = gatedAccess{e.access, g}
				var err error
				if e.refresh, err = app.NewRefresh(e.rdeps, e.ropts); err != nil {
					t.Fatal(err)
				}
			} else {
				e.deps.Audit = gatedAudit{e.audit, g}
				e.build(t)
			}
			var (
				wg         sync.WaitGroup
				refreshed  app.Refreshed
				ferr, rerr error
				r          result
			)
			refresh := func() {
				refreshed, ferr = e.refresh.Refresh(context.Background(),
					app.RefreshCommand{Token: s.Refresh, Transport: app.RefreshByBody, IP: mfaIP})
			}
			revoke := func() {
				_, rerr = e.ctl.RevokeSessions(context.Background(), write("k", "x"), e.user.ID, r.empty)
			}
			first, second := refresh, revoke
			if !refreshFirst {
				first, second = revoke, refresh
			}
			wg.Go(first)
			g.waitEntered(t)
			wg.Go(second)
			e.waitForLockWaiter(t)
			g.open()
			wg.Wait()

			if rerr != nil || r.err != nil {
				t.Fatalf("revoke: %v, %v", rerr, r.err)
			}
			if got := e.revokeReason(t, s); got != "service_revoked" {
				t.Errorf("session revoked for %q, want service_revoked", got)
			}
			if refreshFirst {
				if ferr != nil {
					t.Fatalf("the refresh that came first: %v", ferr)
				}
				if _, err := e.byBody(t, refreshed.Refresh); codeOf(err) != domain.CodeSessionInvalid {
					t.Errorf("the successor after the revocation: %v, want SESSION_INVALID", err)
				}
			} else if codeOf(ferr) != domain.CodeSessionInvalid {
				t.Errorf("the refresh that waited: %v, want SESSION_INVALID", ferr)
			}
			if _, err := e.byBody(t, s.Refresh); codeOf(err) != domain.CodeSessionInvalid {
				t.Errorf("the first token after the revocation: %v, want SESSION_INVALID", err)
			}
		})
	}
}

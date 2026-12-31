package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// brokenAccess issues no access token.
type brokenAccess struct{ app.AccessIssuer }

func (brokenAccess) Issue(app.AccessGrant) (app.AccessToken, error) {
	return app.AccessToken{}, errors.New("no key")
}

// TestRefreshCounted is auth1_refresh_total (TDD-08 §5.2): one outcome per token of a known
// session, once its transaction committed; none for an unknown token or a failure.
func TestRefreshCounted(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	step := func(what string, tok session.Secret, origin string, want counts) app.Refreshed {
		t.Helper()
		out, _ := e.byCookie(t, tok, origin)
		wantCounted(t, e.metrics, what, "refresh", want)
		return out
	}

	s := e.login(t, "web")
	step("no token", nil, webOrigin, nil)
	step("unknown token", session.Secret("nothing"), webOrigin, nil)
	step("foreign origin", s.Refresh, "https://evil.example.com", counts{"web invalid": 1})
	step("rotated", s.Refresh, webOrigin, counts{"web ok": 1})
	step("again in the window", s.Refresh, webOrigin, counts{"web grace": 1})
	e.backdate(t, s.Refresh, refreshGrace.Seconds()+1)
	step("again after it", s.Refresh, webOrigin, counts{"web reuse": 1})
	step("a revoked session", s.Refresh, webOrigin, counts{"web invalid": 1})

	if _, err := e.byBody(t, e.login(t, "web").Refresh); err == nil {
		t.Error("the wrong transport was accepted")
	}
	wantCounted(t, e.metrics, "wrong transport", "refresh", counts{"web invalid": 1})

	n := e.login(t, "native")
	if _, err := e.byBody(t, n.Refresh); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "another client", "refresh", counts{"native ok": 1})

	gone := e.login(t, "web")
	e.do(t, func(ctx context.Context) error {
		if _, err := e.repo.GetForUpdate(ctx, e.user.ID); err != nil {
			return err
		}
		return e.repo.SetRoles(ctx, e.user.ID, []string{"other"}, "system")
	})
	step("roles removed", gone.Refresh, webOrigin, counts{"web invalid": 1})
}

// TestRefreshFailureNotCounted: a refresh that fails rolls back and counts nothing, so the retry
// that rotates the token is the one counted.
func TestRefreshFailureNotCounted(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	s := e.login(t, "web")
	d := e.rdeps
	d.Access = brokenAccess{}
	broken, err := app.NewRefresh(d, e.ropts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := broken.Refresh(t.Context(), app.RefreshCommand{Token: s.Refresh, Transport: app.RefreshByCookie,
		Origin: webOrigin, IP: mfaIP}); err == nil {
		t.Fatal("refreshed without an access token")
	}
	wantCounted(t, e.metrics, "failure", "refresh", nil)
	if _, err := e.byCookie(t, s.Refresh, webOrigin); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "retry", "refresh", counts{"web ok": 1})
}

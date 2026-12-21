package app_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/session"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
)

// R-3: replicas whose clocks disagree by up to ±29 s see one grace window, because the window is
// the database's now() - rotated_at, never an app clock. Two refresh use cases share one database,
// their fake clocks 29 s behind and ahead of the wall time; the old token's rotation is back-dated
// in SQL to just inside and just outside refresh_reuse_grace, and each replica presents it. An
// app-clock window would refuse the inside case on the replica ahead and accept the outside case
// on the replica behind, widening the window by 29 s.
func TestRefreshGraceReplicasSkewed(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	replicas := map[string]*app.Refresh{}
	for name, offset := range map[string]time.Duration{"behind": -29 * time.Second, "ahead": 29 * time.Second} {
		d := e.rdeps
		d.Clock = fakes.NewClock(time.Now().Add(offset))
		r, err := app.NewRefresh(d, e.ropts)
		if err != nil {
			t.Fatal(err)
		}
		replicas[name] = r
	}
	present := func(r *app.Refresh, tok session.Secret) (app.Refreshed, error) {
		return r.Refresh(t.Context(), app.RefreshCommand{Token: tok, Transport: app.RefreshByCookie, Origin: webOrigin, IP: mfaIP})
	}

	t.Run("just inside the window", func(t *testing.T) {
		s := e.login(t, "web")
		first, err := e.byCookie(t, s.Refresh, webOrigin)
		if err != nil {
			t.Fatal(err)
		}
		e.backdate(t, s.Refresh, refreshGrace.Seconds()-1)
		for name, r := range replicas {
			out, err := present(r, s.Refresh)
			if err != nil {
				t.Errorf("%s: %v; within the window every replica answers the successor", name, err)
				continue
			}
			if !bytes.Equal(out.Refresh, first.Refresh) {
				t.Errorf("%s: a different successor", name)
			}
		}
		if e.revokeReason(t, s) != "" {
			t.Error("the session was revoked inside the window")
		}
	})

	t.Run("just outside the window", func(t *testing.T) {
		for name, r := range replicas {
			s := e.login(t, "web")
			if _, err := e.byCookie(t, s.Refresh, webOrigin); err != nil {
				t.Fatal(err)
			}
			e.backdate(t, s.Refresh, refreshGrace.Seconds()+1)
			_, err := present(r, s.Refresh)
			wantCode(t, err, domain.CodeSessionInvalid)
			if got := e.revokeReason(t, s); got != string(session.RevokeRefreshReuse) {
				t.Errorf("%s: revoke_reason = %q; past refresh_reuse_grace every replica sees reuse", name, got)
			}
		}
	})
}

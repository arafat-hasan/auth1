package ops_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/ops"
)

const wait = 15 * time.Minute

func newKeys(t *testing.T, e *opsEnv, file ...ops.FileKey) *ops.Keys {
	t.Helper()
	k, err := ops.NewKeys(postgres.NewSigningKeys(e.db), e.uow, e.audit, file, wait)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKeysList(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	e.exec(t, `INSERT INTO signing_keys (kid, alg, first_published_at, activated_at, retired_at) VALUES
		('k-old', 'RS256', now() - interval '2 days', now() - interval '1 day', now() - interval '1 hour'),
		('k-new', 'RS256', now() - interval '1 minute', NULL, NULL),
		('k-gone', 'ES256', now() - interval '9 days', now() - interval '8 days', now() - interval '7 days')`)
	k := newKeys(t, e, ops.FileKey{Kid: "k-new", Alg: "RS256", State: "active"}, ops.FileKey{Kid: "k-old", Alg: "RS256", State: "retired"},
		ops.FileKey{Kid: "k-next", Alg: "ES256", State: "next"})
	got, err := k.List(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		Kid, Alg, State              string
		Published, Waited, Activated bool
	}
	var rows []row
	for _, s := range got {
		r := row{Kid: s.Kid, Alg: s.Alg, State: s.State, Published: s.Published != nil}
		if s.Published != nil {
			r.Waited, r.Activated = s.Published.Waited, s.Published.ActivatedAt != nil
		}
		rows = append(rows, r)
	}
	// The file's keys in its order, then those the file no longer has.
	want := []row{{"k-new", "RS256", "active", true, false, false}, {"k-old", "RS256", "retired", true, true, true},
		{"k-next", "ES256", "next", false, false, false}, {"k-gone", "ES256", "", true, true, true}}
	if diff := cmp.Diff(want, rows); diff != "" {
		t.Errorf("keys (-want +got):\n%s", diff)
	}
	if a := e.lastAudit(t, "keys.list", app.OutcomeSuccess); a.Details["count"] != 4.0 {
		t.Errorf("details = %v", a.Details)
	}
}

func TestKeysForceActivate(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	store := postgres.NewSigningKeys(e.db)
	e.exec(t, `INSERT INTO signing_keys (kid, alg, first_published_at) VALUES
		('k-new', 'RS256', now()), ('k-ready', 'RS256', now() - interval '2 days'), ('k-old', 'RS256', now() - interval '3 days')`)
	k := newKeys(t, e, ops.FileKey{Kid: "k-new", Alg: "RS256", State: "active"}, ops.FileKey{Kid: "k-unseen", Alg: "ES256", State: "next"},
		ops.FileKey{Kid: "k-ready", Alg: "RS256", State: "next"}, ops.FileKey{Kid: "k-old", Alg: "RS256", State: "retired"})
	if ok, err := store.Activate(t.Context(), "k-new", wait); err != nil || ok {
		t.Fatalf("before: Activate = %v, %v; want the wait of I-14", ok, err)
	}
	// k-unseen: no replica has published it yet.
	for _, kid := range []string{"k-new", "k-unseen"} {
		if changed, err := k.ForceActivate(t.Context(), "alice", kid); err != nil || !changed {
			t.Fatalf("%s: ForceActivate = %v, %v", kid, changed, err)
		}
		if a := e.lastAudit(t, "keys.force_activate", app.OutcomeSuccess); a.Details["kid"] != kid || a.Details["changed"] != true {
			t.Errorf("details = %v", a.Details)
		}
		if ok, err := store.Activate(t.Context(), kid, wait); err != nil || !ok {
			t.Errorf("%s: Activate = %v, %v; want it to sign at once", kid, ok, err)
		}
	}
	// Again, and for a key that has waited: nothing changes.
	before := e.strings(t, "SELECT kid || first_published_at::text FROM signing_keys")
	for _, kid := range []string{"k-new", "k-ready"} {
		if changed, err := k.ForceActivate(t.Context(), "alice", kid); err != nil || changed {
			t.Errorf("%s again: ForceActivate = %v, %v; want no change", kid, changed, err)
		}
	}
	if diff := cmp.Diff(before, e.strings(t, "SELECT kid || first_published_at::text FROM signing_keys")); diff != "" {
		t.Errorf("publication times moved (-before +after):\n%s", diff)
	}
	for _, kid := range []string{"k-old", "nonsense"} {
		if _, err := k.ForceActivate(t.Context(), "alice", kid); !errors.Is(err, ops.ErrKeyNotUsable) {
			t.Errorf("%s: ForceActivate = %v, want ErrKeyNotUsable", kid, err)
		}
		// The entry does not repeat what was typed.
		if a := e.lastAudit(t, "keys.force_activate", app.OutcomeFailure); !cmp.Equal(a.Details, map[string]any{"reason": "key not active or next"}) {
			t.Errorf("%s: details = %v", kid, a.Details)
		}
	}
	if _, err := k.ForceActivate(t.Context(), "", "k-new"); !errors.Is(err, ops.ErrActor) {
		t.Errorf("no actor: %v", err)
	}
}

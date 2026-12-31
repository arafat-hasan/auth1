package ops_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/ops"
)

var errAudit = errors.New("audit down")

// noSuccess refuses the entries of a success that refuse picks.
type noSuccess struct {
	app.AuditWriter
	refuse func(app.AuditEntry) bool
}

func (a noSuccess) Write(ctx context.Context, entry app.AuditEntry) error {
	if entry.Outcome == app.OutcomeSuccess && a.refuse(entry) {
		return errAudit
	}
	return a.AuditWriter.Write(ctx, entry)
}

// TestNoChangeWithoutAudit checks that a change whose audit entry cannot be written is rolled back
// (SDD §6).
func TestNoChangeWithoutAudit(t *testing.T) {
	t.Parallel()
	all := func(app.AuditEntry) bool { return true }
	for name, prepare := range map[string]func(t *testing.T, e *opsEnv) (action string, run func() error){
		"erase": func(t *testing.T, e *opsEnv) (string, func() error) {
			id, _ := e.personal(t)
			e.closeAccount(t, id)
			a := newAccounts(t, e, noSuccess{e.audit, all})
			return "accounts.erase", func() error { _, err := a.Erase(t.Context(), "alice", id); return err }
		},
		"rebuild": func(t *testing.T, e *opsEnv) (string, func() error) {
			e.fillIndexes(t)
			x := newRebuild(t, e, e.newIndex, func(w app.AuditWriter) app.AuditWriter { return noSuccess{w, all} })
			return "crypto.rebuild_bidx", func() error { _, err := x.Rebuild(t.Context(), "alice"); return err }
		},
		"force-activate": func(t *testing.T, e *opsEnv) (string, func() error) {
			k, err := ops.NewKeys(postgres.NewSigningKeys(e.db), e.uow, noSuccess{e.audit, all}, []ops.FileKey{{Kid: "k", Alg: "RS256", State: "active"}}, wait)
			if err != nil {
				t.Fatal(err)
			}
			return "keys.force_activate", func() error { _, err := k.ForceActivate(t.Context(), "alice", "k"); return err }
		},
		"revoke one account": func(t *testing.T, e *opsEnv) (string, func() error) {
			id := e.someone(t)
			e.session(t, id)
			s := newSessions(t, e, noSuccess{e.audit, all}, 2)
			return "sessions.revoke_all", func() error { _, err := s.RevokeAccount(t.Context(), "alice", id); return err }
		},
		"revoke all": func(t *testing.T, e *opsEnv) (string, func() error) {
			e.session(t, e.someone(t))
			s := newSessions(t, e, noSuccess{e.audit, all}, 2)
			return "sessions.revoke_all", func() error { _, err := s.RevokeAll(t.Context(), "alice"); return err }
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newOpsEnv(t)
			action, run := prepare(t, e)
			before := e.dump(t)
			if err := run(); !errors.Is(err, errAudit) {
				t.Fatalf("the command = %v, want the audit's error", err)
			}
			after := e.dump(t)
			delete(before, "auth_audit")
			delete(after, "auth_audit")
			if diff := cmp.Diff(before, after); diff != "" {
				t.Errorf("a change without its audit entry stands (-before +after):\n%s", diff)
			}
			if a := e.lastAudit(t, action, app.OutcomeFailure); a.Details["reason"] != "failed" {
				t.Errorf("audit = %+v", a)
			}
		})
	}
}

// TestRunNotAudited checks that a run of many transactions says so when only its last entry is missing.
func TestRunNotAudited(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	e.session(t, e.someone(t))
	audit := noSuccess{e.audit, func(a app.AuditEntry) bool { return a.AccountID == uuid.Nil }}
	if got, err := newSessions(t, e, audit, 2).RevokeAll(t.Context(), "alice"); !errors.Is(err, ops.ErrNotAudited) || got.Sessions != 1 {
		t.Errorf("RevokeAll = %+v, %v; want 1 session and ErrNotAudited", got, err)
	}
	f, err := ops.NewFields(postgres.NewOperatorFields(e.db, e.rings.during), audit, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.Reencrypt(t.Context(), "alice", 2); !errors.Is(err, ops.ErrNotAudited) || got.Resealed != 2 {
		t.Errorf("Reencrypt = %+v, %v; want 2 values and ErrNotAudited", got, err)
	}
}

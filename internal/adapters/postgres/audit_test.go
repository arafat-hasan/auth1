package postgres_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
)

var _ app.AuditWriter = (*postgres.Audit)(nil)

// auditRow is an auth_audit row without id and at, nullable columns as their text.
type auditRow struct {
	AccountID               uuid.NullUUID
	ActorKind               app.ActorKind
	ActorID, OnBehalf       sql.NullString
	Action                  string
	Outcome                 app.Outcome
	ClientID, IP, UserAgent sql.NullString
	Details                 map[string]any
	AtIsNow                 bool
}

// auditRows returns every auth_audit row, ordered by id.
func auditRows(t *testing.T, e *accountsEnv) []auditRow {
	t.Helper()
	rs, err := e.su.QueryContext(t.Context(), `
		SELECT account_id, actor_kind, actor_id, on_behalf, action, outcome, client_id, host(ip), user_agent,
		       details::text, at BETWEEN now() - interval '1 minute' AND now()
		FROM auth_audit ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rs.Close() }()
	var out []auditRow
	for rs.Next() {
		var (
			r       auditRow
			details string
		)
		if err := rs.Scan(&r.AccountID, &r.ActorKind, &r.ActorID, &r.OnBehalf, &r.Action, &r.Outcome,
			&r.ClientID, &r.IP, &r.UserAgent, &details, &r.AtIsNow); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(details), &r.Details); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	if err := rs.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// nullString is s as a non-null sql.NullString.
func nullString(s string) sql.NullString { return sql.NullString{String: s, Valid: true} }

func TestAuditWrite(t *testing.T) {
	t.Parallel()
	e := accountsDB(t)
	audit := postgres.NewAudit(e.app)
	id := e.ids.New()

	full := app.AuditEntry{
		AccountID: id, ActorKind: app.ActorService, ActorID: "spiffe://example.org/support", OnBehalf: "agent 42",
		Action: "account.suspend", Outcome: app.OutcomeSuccess, ClientID: "support-console",
		IP: netip.MustParseAddr("2001:db8::1"), UserAgent: "curl/8.0",
		Details: map[string]any{"reason_code": "abuse", "sessions_revoked": 2},
	}
	bare := app.AuditEntry{ActorKind: app.ActorAnonymous, Action: "sign_in", Outcome: app.OutcomeFailure}
	for _, entry := range []app.AuditEntry{full, bare} {
		if err := audit.Write(t.Context(), entry); err != nil {
			t.Fatalf("Write(%s): %v", entry.Action, err)
		}
	}

	want := []auditRow{
		{
			AccountID: uuid.NullUUID{UUID: id, Valid: true}, ActorKind: app.ActorService,
			ActorID: nullString("spiffe://example.org/support"), OnBehalf: nullString("agent 42"),
			Action: "account.suspend", Outcome: app.OutcomeSuccess, ClientID: nullString("support-console"),
			IP: nullString("2001:db8::1"), UserAgent: nullString("curl/8.0"),
			Details: map[string]any{"reason_code": "abuse", "sessions_revoked": float64(2)}, AtIsNow: true,
		},
		{ActorKind: app.ActorAnonymous, Action: "sign_in", Outcome: app.OutcomeFailure, Details: map[string]any{}, AtIsNow: true},
	}
	if diff := cmp.Diff(want, auditRows(t, e)); diff != "" {
		t.Errorf("audit rows (-want +got):\n%s", diff)
	}
}

// TestAuditWriteNUL: PostgreSQL stores no NUL, and one in a request must not cost its audit entry.
func TestAuditWriteNUL(t *testing.T) {
	t.Parallel()
	e := accountsDB(t)
	err := postgres.NewAudit(e.app).Write(t.Context(), app.AuditEntry{
		ActorKind: app.ActorAnonymous, Action: "sign_in", Outcome: app.OutcomeFailure, ClientID: "w\x00eb",
		ActorID: "a\x00", OnBehalf: "b\x00", UserAgent: "c\x00",
		Details: map[string]any{"type": "\x00", "types": []string{"a\x00", `\u0000`}, "n": 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []auditRow{{
		ActorKind: app.ActorAnonymous, Action: "sign_in", Outcome: app.OutcomeFailure, ClientID: nullString("w\uFFFDeb"),
		ActorID: nullString("a\uFFFD"), OnBehalf: nullString("b\uFFFD"), UserAgent: nullString("c\uFFFD"),
		Details: map[string]any{"type": "\uFFFD", "types": []any{"a\uFFFD", `\u0000`}, "n": float64(2)}, AtIsNow: true,
	}}
	if diff := cmp.Diff(want, auditRows(t, e)); diff != "" {
		t.Errorf("audit rows (-want +got):\n%s", diff)
	}
}

// TestAuditInUnitOfWork checks that an entry written inside a use case commits or rolls back with
// it, and that one written after the rollback, outside the transaction, stays.
func TestAuditInUnitOfWork(t *testing.T) {
	t.Parallel()
	e := accountsDB(t)
	audit := postgres.NewAudit(e.app)

	e.do(t, func(ctx context.Context) error {
		return audit.Write(ctx, app.AuditEntry{ActorKind: app.ActorSystem, Action: "committed", Outcome: app.OutcomeSuccess})
	})
	failed := errors.New("use case failed")
	err := e.uow.Do(t.Context(), func(ctx context.Context) error {
		if err := audit.Write(ctx, app.AuditEntry{ActorKind: app.ActorSystem, Action: "rolled_back", Outcome: app.OutcomeSuccess}); err != nil {
			return err
		}
		return failed
	})
	if !errors.Is(err, failed) {
		t.Fatalf("Do = %v, want the use case's error", err)
	}
	if err := audit.Write(t.Context(), app.AuditEntry{ActorKind: app.ActorSystem, Action: "after_rollback", Outcome: app.OutcomeFailure}); err != nil {
		t.Fatal(err)
	}

	var actions []string
	for _, r := range auditRows(t, e) {
		actions = append(actions, r.Action)
	}
	if diff := cmp.Diff([]string{"committed", "after_rollback"}, actions); diff != "" {
		t.Errorf("audited actions (-want +got):\n%s", diff)
	}
}

// TestAuditRefuses checks that an entry the audit log would not take, or would take with a value
// nobody can query, is refused before the database: nothing is written.
func TestAuditRefuses(t *testing.T) {
	t.Parallel()
	e := accountsDB(t)
	audit := postgres.NewAudit(e.app)
	for _, c := range []struct {
		name  string
		entry app.AuditEntry
		want  error
	}{
		{"actor kind", app.AuditEntry{ActorKind: "servce", Action: "x", Outcome: app.OutcomeSuccess}, app.ErrAuditEntryInvalid},
		{"no actor kind", app.AuditEntry{Action: "x", Outcome: app.OutcomeSuccess}, app.ErrAuditEntryInvalid},
		{"outcome", app.AuditEntry{ActorKind: app.ActorSystem, Action: "x", Outcome: "sucess"}, app.ErrAuditEntryInvalid},
		{"no action", app.AuditEntry{ActorKind: app.ActorSystem, Outcome: app.OutcomeSuccess}, app.ErrAuditEntryInvalid},
		{"details", app.AuditEntry{
			ActorKind: app.ActorSystem, Action: "x", Outcome: app.OutcomeSuccess, Details: map[string]any{"bad": make(chan int)},
		}, nil},
	} {
		err := audit.Write(t.Context(), c.entry)
		if err == nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: Write = %v, want %v", c.name, err, c.want)
		}
	}
	if rows := auditRows(t, e); len(rows) != 0 {
		t.Errorf("audit rows = %v, want none", rows)
	}
}

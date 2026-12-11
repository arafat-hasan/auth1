package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
)

// runOutbox runs "auth1 outbox args…" with environ and returns its output.
func runOutbox(t *testing.T, environ []string, args ...string) (string, error) {
	t.Helper()
	cmd := newOutboxCmd(func() []string { return environ })
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(context.Background())
	return out.String(), err
}

// outboxRow inserts an event row as superuser and returns its id.
func outboxRow(t *testing.T, db *sql.DB, version int, state string) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	set := map[string]string{
		"parked":    "parked_at = now(), attempts = 20, last_error = 'parked: attempts exhausted'",
		"pending":   "attempts = 0",
		"published": "published_at = now()",
	}[state]
	if _, err := db.ExecContext(t.Context(), `
		INSERT INTO outbox (id, destination, subject, account_version, type, body, created_at, next_attempt_at)
		VALUES ($1, 'event', $2, $3, 'account.deleted', '{"secret":"ada@example.org"}', now(), now())`,
		id, uuid.New(), version); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(t.Context(), "UPDATE outbox SET "+set+" WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestOutboxCmd(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	dsn := pgtest.DSN(t)
	appDSN := filepath.Join(t.TempDir(), "dsn")
	writeFile(t, appDSN, pgtest.As(t, dsn, pgtest.App))
	env := append([]string{"AUTH1_DATABASE_DSN_FILE=" + appDSN}, developmentEnv...)
	su, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = su.Close() }()
	parked, pending, published := outboxRow(t, su, 1, "parked"), outboxRow(t, su, 1, "pending"), outboxRow(t, su, 1, "published")
	cfg := []string{"--config", "config.example.yaml"}
	run := func(args ...string) (string, error) {
		t.Helper()
		out, err := runOutbox(t, env, append(args, cfg...)...)
		if strings.Contains(out, "ada@example.org") {
			t.Errorf("outbox %v printed a row body: %s", args, out)
		}
		return out, err
	}

	out, err := run("list", "--parked", "--actor", "alice")
	if err != nil || !strings.Contains(out, parked.String()) || strings.Contains(out, pending.String()) ||
		!strings.Contains(out, "account.deleted") || !strings.Contains(out, "parked: attempts exhausted") {
		t.Errorf("list: %v\n%s", err, out)
	}

	if out, err := run("skip", published.String(), "--actor", "alice"); !errors.Is(err, app.ErrNotParked) {
		t.Errorf("skip of a published row: %v\n%s", err, out)
	}
	if out, err := run("retry", pending.String(), "--actor", "alice"); !errors.Is(err, app.ErrNotParked) {
		t.Errorf("retry of a pending row: %v\n%s", err, out)
	}
	if out, err := run("retry", parked.String(), "--actor", "alice"); err != nil || !strings.Contains(out, "retried "+parked.String()) {
		t.Errorf("retry: %v\n%s", err, out)
	}
	var attempts int
	var isParked bool
	if err := su.QueryRowContext(t.Context(), "SELECT attempts, parked_at IS NOT NULL FROM outbox WHERE id = $1", parked).
		Scan(&attempts, &isParked); err != nil {
		t.Fatal(err)
	}
	if attempts != 0 || isParked {
		t.Errorf("after retry: attempts %d, parked %v", attempts, isParked)
	}
	if out, err := run("list", "--parked", "--actor", "alice"); err != nil || !strings.Contains(out, "no parked rows") {
		t.Errorf("list after retry: %v\n%s", err, out)
	}
	another := outboxRow(t, su, 2, "parked")
	if out, err := run("skip", another.String(), "--actor", "alice"); err != nil || !strings.Contains(out, "skipped "+another.String()) {
		t.Errorf("skip: %v\n%s", err, out)
	}

	// The audit log: every command as the operator, the refusals as failures.
	rows, err := su.QueryContext(t.Context(), `
		SELECT action, outcome FROM auth_audit WHERE actor_kind = 'operator' AND actor_id = 'alice' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []string
	for rows.Next() {
		var action, outcome string
		if err := rows.Scan(&action, &outcome); err != nil {
			t.Fatal(err)
		}
		got = append(got, action+" "+outcome)
	}
	want := []string{"outbox.list success", "outbox.skip failure", "outbox.retry failure", "outbox.retry success",
		"outbox.list success", "outbox.skip success"}
	if strings.Join(got, ", ") != strings.Join(want, ", ") {
		t.Errorf("audit = %v, want %v", got, want)
	}
}

// TestOutboxCmdRefuses checks the refusals that need no database: they fail before it is
// opened, with a configuration that could not open one.
func TestOutboxCmdRefuses(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	env := append([]string{"AUTH1_DATABASE_DSN_FILE=" + filepath.Join(t.TempDir(), "absent")}, developmentEnv...)
	id := uuid.New().String()
	for name, args := range map[string][]string{
		"no actor":         {"retry", id},
		"empty actor":      {"retry", id, "--actor", ""},
		"unprintable":      {"retry", id, "--actor", "al\tice"},
		"bad id":           {"retry", "not-a-uuid", "--actor", "alice"},
		"no id":            {"skip", "--actor", "alice"},
		"list without -p":  {"list", "--actor", "alice"},
		"bad limit":        {"list", "--parked", "--limit", "0", "--actor", "alice"},
		"list without act": {"list", "--parked"},
	} {
		out, err := runOutbox(t, env, append(args, "--config", "config.example.yaml")...)
		if err == nil {
			t.Errorf("%s: accepted\n%s", name, out)
			continue
		}
		if strings.Contains(err.Error()+out, "absent") || strings.Contains(err.Error()+out, "configuration has") {
			t.Errorf("%s: reached the configuration: %v\n%s", name, err, out)
		}
	}
}

package main

import (
	"bytes"
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/spf13/cobra"

	"github.com/arafat-hasan/auth1/internal/adapters/keyring"
	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
)

// runOperator executes "auth1 <args>" for the operator commands with environ.
func runOperator(t *testing.T, environ []string, args ...string) (string, error) {
	t.Helper()
	env := func() []string { return environ }
	root := &cobra.Command{Use: "auth1", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(newKeysCmd(env))
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.ExecuteContext(context.Background())
	return out.String(), err
}

// operatorDB is a migrated database for the commands, the environment that points them at it, and
// a superuser's connection.
func operatorDB(t *testing.T) (env []string, su *sql.DB) {
	t.Helper()
	t.Chdir(filepath.Join("..", ".."))
	dsn := pgtest.DSN(t)
	path := filepath.Join(t.TempDir(), "dsn")
	writeFile(t, path, pgtest.As(t, dsn, pgtest.App))
	su, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = su.Close() })
	return append([]string{"AUTH1_DATABASE_DSN_FILE=" + path}, developmentEnv...), su
}

// operatorAudits returns "action outcome" of every row of the operator alice, in order.
func operatorAudits(t *testing.T, su *sql.DB) []string {
	t.Helper()
	rows, err := su.QueryContext(t.Context(),
		"SELECT action || ' ' || outcome FROM auth_audit WHERE actor_kind = 'operator' AND actor_id = 'alice' ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// asAlice are the flags every command takes.
var asAlice = []string{"--config", "config.example.yaml", "--actor", "alice"}

func TestKeysCmd(t *testing.T) {
	env, su := operatorDB(t)
	f, err := keyring.Load("testdata/example/secrets/signing/keyring.yaml")
	if err != nil {
		t.Fatal(err)
	}
	kid := f.Active().Kid
	if out, err := runOperator(t, env, append([]string{"keys", "list"}, asAlice...)...); err != nil ||
		!strings.Contains(out, kid) || !strings.Contains(out, "active") {
		t.Errorf("list: %v\n%s", err, out)
	}
	force := append(append([]string{"keys", "force-activate"}, asAlice...), "--")
	for _, want := range []string{"may sign now", "nothing changed"} {
		if out, err := runOperator(t, env, append(slices.Clone(force), kid)...); err != nil || !strings.Contains(out, want) {
			t.Errorf("force-activate = %v, want %q\n%s", err, want, out)
		}
	}
	if out, err := runOperator(t, env, append([]string{"keys", "list"}, asAlice...)...); err != nil || !strings.Contains(out, "over") {
		t.Errorf("list after: %v\n%s", err, out)
	}
	if out, err := runOperator(t, env, append(slices.Clone(force), "-unknown")...); err == nil {
		t.Errorf("force-activate of an unknown kid succeeded\n%s", out)
	}
	want := []string{"keys.list success", "keys.force_activate success", "keys.force_activate success", "keys.list success",
		"keys.force_activate failure"}
	if diff := cmp.Diff(want, operatorAudits(t, su)); diff != "" {
		t.Errorf("audit (-want +got):\n%s", diff)
	}
}

// TestOperatorCmdsRefuse checks the refusals that need no configuration: they come before it is
// read, with one that could not open a database.
func TestOperatorCmdsRefuse(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	env := append([]string{"AUTH1_DATABASE_DSN_FILE=" + filepath.Join(t.TempDir(), "absent")}, developmentEnv...)
	for name, args := range map[string][]string{
		"keys list without actor":          {"keys", "list"},
		"keys list with an empty actor":    {"keys", "list", "--actor", ""},
		"force-activate without a kid":     {"keys", "force-activate", "--actor", "alice"},
		"force-activate with an odd actor": {"keys", "force-activate", "k", "--actor", "al\tice"},
	} {
		out, err := runOperator(t, env, append(args, "--config", "config.example.yaml")...)
		if err == nil {
			t.Errorf("%s: accepted\n%s", name, out)
			continue
		}
		if strings.Contains(err.Error()+out, "absent") || strings.Contains(err.Error()+out, "configuration has") {
			t.Errorf("%s: reached the configuration: %v\n%s", name, err, out)
		}
	}
}

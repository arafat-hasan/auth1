package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/keyring"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/ops"
	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
)

// runOperator executes "auth1 <args>" for the operator commands with environ.
func runOperator(t *testing.T, environ []string, args ...string) (string, error) {
	t.Helper()
	env := func() []string { return environ }
	root := &cobra.Command{Use: "auth1", SilenceUsage: true, SilenceErrors: true}
	root.AddCommand(newKeysCmd(env), newSessionsCmd(env), newCryptoCmd(env), newAccountsCmd(env))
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

func TestSessionsCmd(t *testing.T) {
	env, su := operatorDB(t)
	id := uuid.Must(uuid.NewV7())
	if _, err := su.ExecContext(t.Context(), `
		INSERT INTO accounts (id, status, status_changed_at, display_name, locale, registered_via, version, created_at, updated_at)
		VALUES ($1, 'active', now(), '', 'en', 'web', 1, now(), now())`, id); err != nil {
		t.Fatal(err)
	}
	session := func() {
		t.Helper()
		if _, err := su.ExecContext(t.Context(), `
			INSERT INTO sessions (id, account_id, client_id, amr, auth_time, created_at, last_used_at, idle_expires_at, absolute_expires_at)
			VALUES ($1, $2, 'web', '{pwd}', now(), now(), now(), now() + interval '1 day', now() + interval '1 day')`, uuid.New(), id); err != nil {
			t.Fatal(err)
		}
	}
	revoke := func(args ...string) string {
		t.Helper()
		out, err := runOperator(t, env, append(append([]string{"sessions", "revoke-all"}, args...), asAlice...)...)
		if err != nil {
			t.Fatalf("revoke-all %v: %v\n%s", args, err, out)
		}
		return out
	}
	session()
	out := revoke("--account", id.String())
	if !strings.Contains(out, "revoked 1 session") || !strings.Contains(out, "access tokens") {
		t.Errorf("one account: %s", out)
	}
	session()
	session()
	out = revoke("--confirm", "all-accounts")
	if !strings.Contains(out, "revoked 2 sessions of 1 account") || !strings.Contains(out, "access tokens") {
		t.Errorf("every account: %s", out)
	}
	want := []string{"sessions.revoke_all success", "sessions.revoke_all success", "sessions.revoke_all success"}
	if diff := cmp.Diff(want, operatorAudits(t, su)); diff != "" {
		t.Errorf("audit (-want +got):\n%s", diff)
	}
}

// fieldKeyring writes a field keyring of the example's key 1 and a new key 2, one of them active, to
// path.
func fieldKeyring(t *testing.T, path string, active int) {
	t.Helper()
	data, err := os.ReadFile("testdata/example/secrets/fields/keyring.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var one string
	for line := range strings.Lines(string(data)) {
		if _, key, ok := strings.Cut(line, "key:"); ok {
			one = strings.TrimSpace(key)
			break
		}
	}
	state := map[bool]string{true: "active", false: "decrypt"}
	writeFile(t, path, fmt.Sprintf("keys:\n  - {id: 1, key: %s, state: %s}\n  - {id: 2, key: %q, state: %s}\n",
		one, state[active == 1], base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)), state[active == 2]))
}

func TestReencryptCmd(t *testing.T) {
	env, su := operatorDB(t)
	ring := filepath.Join(t.TempDir(), "fields.yaml")
	fieldKeyring(t, ring, 1)
	keys, err := crypto.LoadKeyring(ring, crypto.StateDecrypt)
	if err != nil {
		t.Fatal(err)
	}
	id := uuid.Must(uuid.NewV7())
	name, err := crypto.NewFieldCrypto(keys).Seal(app.NewPlace("accounts", "display_name", id), []byte("Ada Lovelace"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := su.ExecContext(t.Context(), `
		INSERT INTO accounts (id, status, status_changed_at, display_name, locale, registered_via, version, created_at, updated_at)
		VALUES ($1, 'active', now(), $2, 'en', 'web', 1, now(), now())`, id, name); err != nil {
		t.Fatal(err)
	}
	env = append(env, "AUTH1_ENCRYPTION_KEYRING_FILE="+ring)
	fieldKeyring(t, ring, 2)
	reencrypt := append([]string{"crypto", "reencrypt", "--key", "2"}, asAlice...)
	run := func(want string) {
		t.Helper()
		out, err := runOperator(t, env, reencrypt...)
		if err != nil || !strings.HasPrefix(out, want) || strings.Contains(out, "Ada") {
			t.Errorf("reencrypt = %v, want %q\n%s", err, want, out)
		}
	}
	run("moved 1 value to key 2")
	run("moved 0 values to key 2")
	fieldKeyring(t, ring, 1)
	if out, err := runOperator(t, env, reencrypt...); !errors.Is(err, ops.ErrKeyNotActive) || strings.Contains(out, "moved") {
		t.Errorf("with the old key active: %v, want ErrKeyNotActive\n%s", err, out)
	}
	fieldKeyring(t, ring, 2)
	if _, err := su.ExecContext(t.Context(), "UPDATE accounts SET display_name = '\\x0100' WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
	out, err := runOperator(t, env, reencrypt...)
	if !errors.Is(err, ops.ErrUnreadable) || !strings.HasPrefix(out, "INCOMPLETE, keep the old key: moved 0 values") || !strings.Contains(out, "accounts.display_name "+id.String()) {
		t.Errorf("with an unreadable value: %v\n%s", err, out)
	}
	want := []string{"crypto.reencrypt success", "crypto.reencrypt success", "crypto.reencrypt failure", "crypto.reencrypt failure"}
	if diff := cmp.Diff(want, operatorAudits(t, su)); diff != "" {
		t.Errorf("audit (-want +got):\n%s", diff)
	}
}

func TestRebuildCmd(t *testing.T) {
	env, su := operatorDB(t)
	fields, err := crypto.LoadKeyring("testdata/example/secrets/fields/keyring.yaml", crypto.StateDecrypt)
	if err != nil {
		t.Fatal(err)
	}
	id, identifier := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	value, err := crypto.NewFieldCrypto(fields).Seal(app.NewPlace("identifiers", "value", identifier), []byte("ada@example.org"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := su.ExecContext(t.Context(), `
		INSERT INTO accounts (id, status, status_changed_at, display_name, locale, registered_via, version, created_at, updated_at)
		VALUES ($1, 'active', now(), '', 'en', 'web', 1, now(), now())`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := su.ExecContext(t.Context(), `
		INSERT INTO identifiers (id, account_id, type, value, value_bidx, verified_at, created_at)
		VALUES ($1, $2, 'email', $3, 'under another key', now(), now())`, identifier, id, value); err != nil {
		t.Fatal(err)
	}
	rebuild := append([]string{"crypto", "rebuild-bidx"}, asAlice...)
	for _, want := range []string{"rebuilt the indexes of 1 identifier,", "rebuilt the indexes of 0 identifiers,"} {
		if out, err := runOperator(t, env, rebuild...); err != nil || !strings.Contains(out, want) || strings.Contains(out, "ada@") {
			t.Errorf("rebuild-bidx = %v, want %q\n%s", err, want, out)
		}
	}
	// A running service is one connection of its role.
	path, _ := strings.CutPrefix(env[0], "AUTH1_DATABASE_DSN_FILE=")
	dsn, err := os.ReadFile(path) //nolint:gosec // a test file in a temporary directory
	if err != nil {
		t.Fatal(err)
	}
	service, err := sql.Open("pgx", string(dsn))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = service.Close() }()
	if err := service.PingContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if out, err := runOperator(t, env, rebuild...); !errors.Is(err, app.ErrServiceRunning) {
		t.Errorf("beside the service: %v, want ErrServiceRunning\n%s", err, out)
	}
	want := []string{"crypto.rebuild_bidx success", "crypto.rebuild_bidx success", "crypto.rebuild_bidx failure"}
	if diff := cmp.Diff(want, operatorAudits(t, su)); diff != "" {
		t.Errorf("audit (-want +got):\n%s", diff)
	}
}

func TestAccountsCmd(t *testing.T) {
	env, su := operatorDB(t)
	id := uuid.Must(uuid.NewV7())
	if _, err := su.ExecContext(t.Context(), `
		INSERT INTO accounts (id, status, status_changed_at, display_name, locale, registered_via, version, created_at, updated_at)
		VALUES ($1, 'active', now(), 'plain text', 'en', 'web', 1, now(), now())`, id); err != nil {
		t.Fatal(err)
	}
	erase := append([]string{"accounts", "erase", id.String(), "--confirm", id.String()}, asAlice...)
	if out, err := runOperator(t, env, erase...); !errors.Is(err, app.ErrAccountNotDeleted) {
		t.Errorf("erase of an active account: %v\n%s", err, out)
	}
	if _, err := su.ExecContext(t.Context(), "UPDATE accounts SET status = 'deleted' WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
	if out, err := runOperator(t, env, erase...); err != nil || !strings.Contains(out, "erased account "+id.String()) {
		t.Errorf("erase: %v\n%s", err, out)
	}
	want := []string{"accounts.erase failure", "accounts.erase success"}
	if diff := cmp.Diff(want, operatorAudits(t, su)); diff != "" {
		t.Errorf("audit (-want +got):\n%s", diff)
	}
}

// TestOperatorCmdsRefuse checks the refusals that need no configuration: they come before it is
// read, with one that could not open a database.
func TestOperatorCmdsRefuse(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	env := append([]string{"AUTH1_DATABASE_DSN_FILE=" + filepath.Join(t.TempDir(), "absent")}, developmentEnv...)
	id := uuid.New().String()
	for name, args := range map[string][]string{
		"revoke-all without a scope":       {"sessions", "revoke-all", "--actor", "alice"},
		"revoke-all without the word":      {"sessions", "revoke-all", "--confirm", "yes", "--actor", "alice"},
		"revoke-all with an empty account": {"sessions", "revoke-all", "--account", "", "--actor", "alice"},
		"revoke-all of a bad account":      {"sessions", "revoke-all", "--account", "ada", "--actor", "alice"},
		"revoke-all of one and of all":     {"sessions", "revoke-all", "--account", id, "--confirm", "all-accounts", "--actor", "alice"},
		"revoke-all with a stray argument": {"sessions", "revoke-all", id, "--confirm", "all-accounts", "--actor", "alice"},
		"revoke-all without an actor":      {"sessions", "revoke-all", "--confirm", "all-accounts"},
		"erase without an id":              {"accounts", "erase", "--confirm", id, "--actor", "alice"},
		"erase without --confirm":          {"accounts", "erase", id, "--actor", "alice"},
		"erase confirming another":         {"accounts", "erase", id, "--confirm", uuid.New().String(), "--actor", "alice"},
		"erase confirming a word":          {"accounts", "erase", id, "--confirm", "yes", "--actor", "alice"},
		"erase of a bad id":                {"accounts", "erase", "ada", "--confirm", "ada", "--actor", "alice"},
		"erase without an actor":           {"accounts", "erase", id, "--confirm", id},
		"rebuild-bidx without an actor":    {"crypto", "rebuild-bidx"},
		"reencrypt without an actor":       {"crypto", "reencrypt", "--key", "2"},
		"reencrypt without a key":          {"crypto", "reencrypt", "--actor", "alice"},
		"reencrypt to key 0":               {"crypto", "reencrypt", "--key", "0", "--actor", "alice"},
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

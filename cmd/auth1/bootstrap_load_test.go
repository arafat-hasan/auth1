package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
)

// bootstrapFile writes a bootstrap.emails_file holding text.
func bootstrapFile(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "emails.txt")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil { //nolint:gosec // a test file in a temporary directory
		t.Fatal(err)
	}
	return path
}

// TestLoadBootstrap checks TDD-08 §3.1's rules for bootstrap: they apply only when the file names
// an address, and no problem quotes one (P-3).
func TestLoadBootstrap(t *testing.T) {
	t.Parallel()
	client := func(id, link string, roles ...string) config.Client {
		return config.Client{ID: id, LinkBaseURL: link, AllowedRoles: roles}
	}
	const link = "https://app.example.org"
	good := []config.Client{client("user", link, "user"), client("nolink", "", "admin", "user"), client("first", link, "admin", "user"), client("second", link, "admin")}
	for name, tc := range map[string]struct {
		file     string
		edit     func(*config.Config)
		want     []string
		client   string
		problems []string
	}{
		"addresses": {file: "Secret@Example.org\nb@example.org\n", want: []string{"secret@example.org", "b@example.org"}, client: "first"},
		"no address, nothing to check": {file: "# later\n", edit: func(c *config.Config) {
			c.Bootstrap.Roles, c.Clients = nil, nil
			delete(c.Identifiers, "email")
		}},
		"no path": {file: "secret@example.org", edit: func(c *config.Config) { c.Bootstrap.EmailsFile = config.NewSecretFile("") }},
		"missing file": {file: "", edit: func(c *config.Config) { c.Bootstrap.EmailsFile = config.NewSecretFile("/nonexistent/emails.txt") },
			problems: []string{"bootstrap.emails_file"}},
		"bad line":         {file: "b@example.org\nsecret", problems: []string{"bootstrap.emails_file"}},
		"no email type":    {file: "secret@example.org", edit: func(c *config.Config) { delete(c.Identifiers, "email") }, problems: []string{"bootstrap.emails_file"}},
		"no roles":         {file: "secret@example.org", edit: func(c *config.Config) { c.Bootstrap.Roles = nil }, problems: []string{"bootstrap.roles"}},
		"unknown role":     {file: "secret@example.org", edit: func(c *config.Config) { c.Bootstrap.Roles = []string{"admin", "root"} }, problems: []string{"bootstrap.roles"}},
		"no client for it": {file: "secret@example.org", edit: func(c *config.Config) { c.Clients = good[:2] }, problems: []string{"bootstrap.roles"}},
		"roles on two clients": {file: "secret@example.org", edit: func(c *config.Config) {
			c.Bootstrap.Roles, c.Clients = []string{"admin", "user"}, []config.Client{good[0], good[3]}
		}, problems: []string{"bootstrap.roles"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := config.Default()
			cfg.Clients = slices.Clone(good)
			if tc.edit == nil {
				tc.edit = func(*config.Config) {}
			}
			cfg.Bootstrap.EmailsFile = config.NewSecretFile(bootstrapFile(t, tc.file))
			tc.edit(&cfg)
			if len(cfg.Identifiers) == 1 { // without email, the phone must be usable
				p := cfg.Identifiers["phone"]
				p.Required, p.SignIn, p.CallingCodes = true, true, []string{"44"}
				cfg.Identifiers["phone"] = p
			}
			registry, problems := loadIdentifiers(&cfg)
			if len(problems) != 0 {
				t.Fatalf("identifiers: %v", problems)
			}
			got, problems := loadBootstrap(&cfg, registry)
			var paths []string
			for _, p := range problems {
				paths = append(paths, p.Path)
				if strings.Contains(p.Error(), "secret") {
					t.Errorf("problem %v quotes the file", p)
				}
			}
			if !slices.Equal(paths, tc.problems) {
				t.Errorf("problems = %v; want on %v", problems, tc.problems)
			}
			if tc.want == nil {
				if got != nil {
					t.Error("bootstrap is on; want off")
				}
				return
			}
			if got == nil || !slices.EqualFunc(got.Emails, tc.want, func(e app.BootstrapEmail, v string) bool { return e.Value == v }) || got.ClientID != tc.client || !slices.Equal(got.Roles, []string{"admin"}) {
				t.Errorf("the options are not the file's addresses on the client %q", tc.client)
			}
		})
	}
}

// TestBootstrapRefusedAtStart: config check and serve both refuse a bootstrap that cannot work: the
// example has no client that allows admin.
func TestBootstrapRefusedAtStart(t *testing.T) {
	file := bootstrapFile(t, "secret@example.org\n")
	t.Chdir(filepath.Join("..", ".."))
	restoreDefaults(t)
	env := append(slices.Clone(serveEnv), "AUTH1_BOOTSTRAP_EMAILS_FILE="+file)
	var out, buf bytes.Buffer
	check := newConfigCmd(func() []string { return env })
	check.SetOut(&out)
	check.SetErr(&out)
	check.SetArgs([]string{"check", "--config", "config.example.yaml"})
	if err := check.Execute(); !errors.Is(err, errConfigInvalid) || !strings.Contains(out.String(), "  - bootstrap.roles: ") ||
		strings.Contains(out.String(), "secret@") {
		t.Errorf("config check = %v, %s", err, out.String())
	}
	deps := serveDeps{listen: func(string, string) (net.Listener, error) { return nil, errors.New("must not bind") }, telemetryTimeout: time.Second}
	err := newTestServeCmd(deps, &buf, env, "--config", "config.example.yaml")(t.Context())
	if !errors.Is(err, errConfigInvalid) || !strings.Contains(buf.String(), "  - bootstrap.roles: ") {
		t.Errorf("serve = %v, %s", err, buf.String())
	}
}

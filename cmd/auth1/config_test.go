package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/config"
)

// denyList writes a deny-list of n passwords that the default length policy allows and returns its path.
func denyList(t *testing.T, n int) string {
	t.Helper()
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "secret-%06d\n", i)
	}
	path := filepath.Join(t.TempDir(), "deny.txt")
	writeFile(t, path, b.String())
	return path
}

// runConfigCheck runs config check on path, with a deny-list long enough not to be warned of: the
// example's is empty.
func runConfigCheck(t *testing.T, path string) (string, error) {
	t.Helper()
	environ := []string{"AUTH1_PASSWORDS_DENY_LIST_FILE=" + denyList(t, minDenyList)}
	cmd := newConfigCmd(func() []string { return environ })
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"check", "--config", path})
	err := cmd.Execute()
	return out.String(), err
}

// TestConfigCheckExample runs from the repository root, where the example's relative secret
// paths point at the placeholders in testdata/example.
func TestConfigCheckExample(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))

	out, err := runConfigCheck(t, "config.example.yaml")
	if err != nil {
		t.Fatalf("config check: %v\n%s", err, out)
	}
	if out != "configuration OK\n" {
		t.Errorf("output = %q, want %q", out, "configuration OK\n")
	}
}

func TestConfigCheckBroken(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "broken.yaml")
	broken := "tokens:\n  acess: 1m\n  access_ttl: 1h\ndelivery:\n  adapter: capture\n"
	if err := os.WriteFile(path, []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runConfigCheck(t, path)
	if !errors.Is(err, errConfigInvalid) {
		t.Fatalf("config check error = %v, want errConfigInvalid\n%s", err, out)
	}
	if !strings.HasPrefix(out, "configuration has ") {
		t.Errorf("output does not start with the problem count:\n%s", out)
	}
	for _, path := range []string{"tokens.acess", "tokens.access_ttl", "delivery.adapter", "http.issuer", "clients", "service_auth.mode"} {
		if !strings.Contains(out, "  - "+path+": ") {
			t.Errorf("output does not name %s:\n%s", path, out)
		}
	}
}

// TestConfigCheckIdentifiers checks that a configuration that passes Validate still has its
// identifier policy checked against the identifier-type registry (TDD-01 §2.4). It runs from the
// repository root, like TestConfigCheckExample.
func TestConfigCheckIdentifiers(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))

	example, err := os.ReadFile("config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?m)^identifiers:.*\n(?:  .*\n)+`)
	if !re.Match(example) {
		t.Fatal("config.example.yaml has no identifiers block")
	}
	policy := "identifiers:\n" +
		"  email: { required: true, verify: email_link, sign_in: true, calling_codes: [\"44\"] }\n" +
		"  phone: { required: true, verify: email_code }\n" +
		"  username: { verify: email_code }\n"
	path := filepath.Join(t.TempDir(), "identifiers.yaml")
	if err := os.WriteFile(path, re.ReplaceAll(example, []byte(policy)), 0o600); err != nil { //nolint:gosec // a test file in a temporary directory
		t.Fatal(err)
	}
	out, err := runConfigCheck(t, path)
	if !errors.Is(err, errConfigInvalid) {
		t.Fatalf("config check error = %v, want errConfigInvalid\n%s", err, out)
	}
	want := "configuration has 4 problem(s):\n" +
		"  - identifiers.email.calling_codes: applies to phone only\n" +
		"  - identifiers.phone.verify: must be sms_otp\n" +
		"  - identifiers.phone.calling_codes: is empty, so no phone is allowed; required or sign_in needs at least one\n" +
		"  - identifiers.username: unknown identifier type; known: email, phone\n"
	if !strings.HasPrefix(out, want) {
		t.Errorf("output:\n%s\nwant it to start with:\n%s", out, want)
	}
}

func TestConfigCheckUnreadable(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "absent.yaml")
	out, err := runConfigCheck(t, path)
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("config check error = %v, want one naming %s\n%s", err, path, out)
	}
}

func TestConfigCheckRequiresConfig(t *testing.T) {
	t.Parallel()

	cmd := newConfigCmd(func() []string { return nil })
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"check"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("config check without --config: want an error")
	}
}

// TestConfigCheckInvalidKeyring: config check parses and validates the signing keyring.
func TestConfigCheckInvalidKeyring(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))

	pem, err := filepath.Abs(filepath.Join("testdata", "example", "secrets", "signing", "es256.pem"))
	if err != nil {
		t.Fatal(err)
	}
	keyring := filepath.Join(t.TempDir(), "keyring.yaml")
	entry := "  - {alg: ES256, state: active, private_key_file: " + pem + "}\n"
	writeFile(t, keyring, "keys:\n"+entry+entry)
	cmd := newConfigCmd(func() []string { return []string{"AUTH1_KEYS_KEYRING_FILE=" + keyring} })
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"check", "--config", "config.example.yaml"})
	if err := cmd.Execute(); !errors.Is(err, errConfigInvalid) {
		t.Fatalf("config check error = %v, want errConfigInvalid\n%s", err, &out)
	}
	if !strings.Contains(out.String(), "  - keys.keyring_file: signing keyring "+keyring+": ") ||
		!strings.Contains(out.String(), "2 active keys") {
		t.Errorf("output does not name the keyring problem:\n%s", &out)
	}
}

// TestConfigCheckDenyList: config check parses passwords.deny_list_file and names the line of a
// bad one; a missing file is Validate's to report.
func TestConfigCheckDenyList(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))

	bad := filepath.Join(t.TempDir(), "deny.txt")
	writeFile(t, bad, "password\nsecret\xff\n")
	tests := []struct {
		name string
		file string
		want string
	}{
		{"not UTF-8", bad, "  - passwords.deny_list_file: line 2: not UTF-8\n"},
		{"missing", filepath.Join(t.TempDir(), "missing.txt"), "  - passwords.deny_list_file: "},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newConfigCmd(func() []string { return []string{"AUTH1_PASSWORDS_DENY_LIST_FILE=" + tc.file} })
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs([]string{"check", "--config", "config.example.yaml"})
			if err := cmd.Execute(); !errors.Is(err, errConfigInvalid) {
				t.Fatalf("config check error = %v, want errConfigInvalid\n%s", err, &out)
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Errorf("output does not contain %q:\n%s", tc.want, &out)
			}
			if strings.Contains(out.String(), "secret") {
				t.Errorf("output holds a deny-list line:\n%s", &out)
			}
		})
	}
}

// TestWarnDenyList: outside development, a list with fewer than 3000 passwords that the length policy
// allows is warned of, with its count and no entry.
func TestWarnDenyList(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		entries   int
		minLength int
		env       config.Environment
		want      string // "" for no warning
	}{
		{"empty", 0, 12, config.EnvProduction, "entries=0"},
		{"one short", 2999, 12, config.EnvStaging, "entries=2999"},
		{"enough", 3000, 12, config.EnvProduction, ""},
		{"enough, but all below the minimum length", 3000, 15, config.EnvProduction, "entries=0"},
		{"empty in development", 0, 12, config.EnvDevelopment, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := config.Default()
			cfg.App.Environment = tc.env
			cfg.Passwords.MinLength, cfg.Passwords.DenyListFile = tc.minLength, denyList(t, tc.entries)
			policy, problems := loadPasswordPolicy(&cfg)
			if len(problems) != 0 {
				t.Fatal(problems)
			}
			var out bytes.Buffer
			warnDenyList(slog.New(slog.NewTextHandler(&out, nil)), &cfg, policy)
			if tc.want == "" && out.Len() != 0 || !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), "secret") {
				t.Errorf("logged %q; want %q", &out, tc.want)
			}
		})
	}
}

// TestShortDenyListWarned: config check and serve both warn of the example's empty deny-list, and
// neither refuses it. serve then stops at the example's broker URL, which is empty.
func TestShortDenyListWarned(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	const warning = "passwords.deny_list_file has too few passwords"

	cmd := newConfigCmd(func() []string { return nil })
	var out, warned bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&warned)
	cmd.SetArgs([]string{"check", "--config", "config.example.yaml"})
	if err := cmd.Execute(); err != nil || out.String() != "configuration OK\n" || !strings.Contains(warned.String(), warning) {
		t.Errorf("config check = %v, %q, want OK and a warning on stderr:\n%s", err, &out, &warned)
	}

	logs := captureStdout(t)
	err := newTestServeCmd(serveDeps{}, &bytes.Buffer{}, nil, "--config", "config.example.yaml")(context.Background())
	if err == nil || !strings.Contains(err.Error(), "amqp.url_file") {
		t.Errorf("serve = %v, want the empty broker URL refused", err)
	}
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(logs(), warning); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("serve logged no warning:\n%s", logs())
		}
	}
}

// TestConfigCheckAMQP checks that config check reads amqp.url_file but never prints the URL or its
// password, whatever the file holds; the amqps rule is serve's (TDD-08 §3.1). It runs from the
// repository root, like TestConfigCheckExample.
func TestConfigCheckAMQP(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))

	const password = "s3cret-amqp-pw" //nolint:gosec // a test value, not a credential
	dir := t.TempDir()
	amqps := filepath.Join(dir, "amqps")
	writeFile(t, amqps, "amqps://auth1:"+password+"@broker:5671/\n")
	plain := filepath.Join(dir, "amqp")
	writeFile(t, plain, "amqp://auth1:"+password+"@broker:5672/\n")
	tests := []struct {
		name    string
		file    string
		invalid bool
		want    string
	}{
		{"amqps", amqps, false, "configuration OK\n"},
		{"amqp", plain, false, "configuration OK\n"},
		{"missing", filepath.Join(dir, "missing"), true, "  - amqp.url_file: "},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newConfigCmd(func() []string { return []string{"AUTH1_AMQP_URL_FILE=" + tc.file} })
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs([]string{"check", "--config", "config.example.yaml"})
			err := cmd.Execute()
			if tc.invalid != errors.Is(err, errConfigInvalid) || (!tc.invalid && err != nil) {
				t.Fatalf("config check error = %v, want invalid %v\n%s", err, tc.invalid, &out)
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Errorf("output does not contain %q:\n%s", tc.want, &out)
			}
			if strings.Contains(out.String(), password) || strings.Contains(out.String(), "broker:") {
				t.Errorf("output holds the URL:\n%s", &out)
			}
		})
	}
}

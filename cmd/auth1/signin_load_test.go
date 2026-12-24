package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/config"
)

// TestLoadSignInCodes: a client that signs in by code needs a sign-in identifier type its
// otp_channel reaches, or every request would be refused (TDD-08 §3.1).
func TestLoadSignInCodes(t *testing.T) {
	t.Parallel()
	password, both := []config.Factor{config.FactorPassword}, []config.Factor{config.FactorPassword, config.FactorOTP}
	for _, tt := range []struct {
		name        string
		factors     []config.Factor
		channel     string
		phoneSignIn bool
		want        bool // a problem
	}{
		{"sms without a phone sign-in", both, "sms", false, true},
		{"sms with a phone sign-in", both, "sms", true, false},
		{"email", both, "email", false, false},
		{"password only", password, "sms", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := config.Default()
			phone := cfg.Identifiers["phone"]
			phone.SignIn, phone.CallingCodes = tt.phoneSignIn, []string{"44"}
			cfg.Identifiers = map[string]config.IdentifierPolicy{"email": cfg.Identifiers["email"], "phone": phone}
			c := config.Client{ID: "web", FirstFactors: tt.factors}
			switch tt.channel {
			case "sms":
				c.OTPChannel = config.OTPChannelSMS
			case "email":
				c.OTPChannel = config.OTPChannelEmail
			}
			cfg.Clients = []config.Client{c}
			registry, problems := loadIdentifiers(&cfg)
			if len(problems) != 0 {
				t.Fatalf("identifiers: %v", problems)
			}
			problems = loadSignInCodes(&cfg, registry)
			if got := len(problems) == 1 && problems[0].Path == "clients[0].otp_channel"; got != tt.want || (!tt.want && len(problems) != 0) {
				t.Errorf("problems %v; want one on clients[0].otp_channel: %t", problems, tt.want)
			}
		})
	}
}

// TestSignInCodesChecked: config check and serve both refuse such a client, naming the key; the
// example's phone type is no sign-in type.
func TestSignInCodesChecked(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	restoreDefaults(t)
	example, err := os.ReadFile("config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	with := strings.Replace(string(example), "first_factors: [password] ", "first_factors: [password, otp] ", 1)
	if with == string(example) {
		t.Fatal("config.example.yaml has no first_factors: [password]")
	}
	path := filepath.Join(t.TempDir(), "otp.yaml")
	if err := os.WriteFile(path, []byte(with), 0o600); err != nil { //nolint:gosec // a test file in a temporary directory
		t.Fatal(err)
	}
	const want = "  - clients[0].otp_channel: "
	if out, err := runConfigCheck(t, path); !errors.Is(err, errConfigInvalid) || !strings.Contains(out, want) {
		t.Errorf("config check = %v\n%s\nwant a problem on clients[0].otp_channel", err, out)
	}
	deps := serveDeps{listen: func(string, string) (net.Listener, error) { return nil, errors.New("must not bind") },
		telemetryTimeout: time.Second}
	var out bytes.Buffer
	if err := newTestServeCmd(deps, &out, developmentEnv, "--config", path)(t.Context()); !errors.Is(err, errConfigInvalid) || !strings.Contains(out.String(), want) {
		t.Errorf("serve = %v\n%s\nwant a problem on clients[0].otp_channel", err, out.String())
	}
}

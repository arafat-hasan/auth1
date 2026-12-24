package main

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/arafat-hasan/auth1/internal/adapters/delivery/direct"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

const secretMarker = "SECRET-MARKER"

// writeTemplates writes files, relative paths to contents, under a new templates directory.
func writeTemplates(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, p, body)
	}
	return dir
}

// writeTestFile writes data to path, a file under a test's temporary directory.
func writeTestFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil { //nolint:gosec // a test file in a temporary directory
		t.Fatal(err)
	}
}

// someTemplates covers sign_in_code by both channels and nothing else.
func someTemplates(t *testing.T) string {
	return writeTemplates(t, map[string]string{
		"auth.sign_in_code/en/subject.txt": "Your code",
		"auth.sign_in_code/en/body.txt":    "Code {{.code}}",
		"auth.sign_in_code/en/body.html":   "<p>Code {{.code}}</p>",
		"auth.sign_in_code/en/sms.txt":     "Code {{.code}}",
	})
}

// directConfig is a configuration with the direct adapter, SMTP with a password and an SMS
// gateway with a token, both secret files holding secretMarker, and phones under +44 allowed.
func directConfig(t *testing.T, templates string) *config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.Delivery.Adapter = config.DeliveryDirect
	d := &cfg.Delivery.Direct
	d.TemplatesDir = templates
	d.SMTP.Host, d.SMTP.Port, d.SMTP.From, d.SMTP.Username = "smtp.example.test", 587, "Example <no-reply@example.test>", "mailer"
	dir := t.TempDir()
	d.SMTP.PasswordFile = config.NewSecretFile(filepath.Join(dir, "smtp-password"))
	writeTestFile(t, d.SMTP.PasswordFile.Path(), secretMarker+"-password\n")
	d.SMS.URL, d.SMS.Sender = "https://sms.example.test/send", "Example"
	d.SMS.TokenFile = config.NewSecretFile(filepath.Join(dir, "sms-token"))
	writeTestFile(t, d.SMS.TokenFile.Path(), secretMarker+"-token\n")
	p := cfg.Identifiers["phone"]
	p.CallingCodes = []string{"44"}
	cfg.Identifiers["phone"] = p
	return &cfg
}

func runLoadDirect(t *testing.T, cfg *config.Config) (*directParts, []*config.Problem, string) {
	t.Helper()
	registry, problems := loadIdentifiers(cfg)
	if len(problems) > 0 {
		t.Fatalf("identifiers: %v", problems)
	}
	types, problems := loadMessageTypes(cfg)
	if len(problems) > 0 {
		t.Fatalf("types: %v", problems)
	}
	var log bytes.Buffer
	parts, problems := loadDirect(cfg, registry, types, nil, slog.New(slog.NewTextHandler(&log, nil)))
	return parts, problems, log.String()
}

func problemPathsOf(problems []*config.Problem) []string {
	var out []string
	for _, p := range problems {
		out = append(out, p.Path)
	}
	return out
}

func TestLoadDirect(t *testing.T) {
	t.Parallel()
	parts, problems, log := runLoadDirect(t, directConfig(t, someTemplates(t)))
	if len(problems) > 0 || parts == nil || parts.templates == nil || parts.mail == nil || parts.sms == nil {
		t.Fatalf("loadDirect = %+v, %v; want templates and both transports", parts, problems)
	}
	// One warning per type without a default-locale template, none for sign_in_code.
	if n := strings.Count(log, "type=auth.notice_password_changed"); n != 1 {
		t.Errorf("%d warnings for auth.notice_password_changed, want 1:\n%s", n, log)
	}
	// With an email type, notices go only by email.
	if !strings.Contains(log, "type=auth.notice_password_changed locale=en channels=email\n") {
		t.Errorf("no warning for the notice by email alone:\n%s", log)
	}
	// The notices of a change by support go to the phone too (TDD-02 §7.2).
	for _, typ := range []string{"auth.notice_email_change_requested", "auth.notice_identifier_changed"} {
		if !strings.Contains(log, "type="+typ+" locale=en channels=email,sms\n") {
			t.Errorf("no warning for %s by email and SMS:\n%s", typ, log)
		}
	}
	if strings.Contains(log, "type=auth.sign_in_code") {
		t.Errorf("warned for a type with templates:\n%s", log)
	}
	if strings.Contains(log, secretMarker) {
		t.Errorf("a secret was logged:\n%s", log)
	}
}

func TestLoadDirectNotDirect(t *testing.T) {
	t.Parallel()
	cfg := directConfig(t, someTemplates(t))
	cfg.Delivery.Adapter = config.DeliveryNotification
	if parts, problems, _ := runLoadDirect(t, cfg); parts != nil || problems != nil {
		t.Errorf("loadDirect = %+v, %v; want nothing for another adapter", parts, problems)
	}
}

func TestLoadDirectRefuses(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		change func(t *testing.T, c *config.Config)
		want   string
	}{
		{"email in use without SMTP", func(_ *testing.T, c *config.Config) { c.Delivery.Direct.SMTP.Host = "" },
			"delivery.direct.smtp.host"},
		{"phones allowed without an SMS gateway", func(_ *testing.T, c *config.Config) { c.Delivery.Direct.SMS.URL = "" },
			"delivery.direct.sms.url"},
		{"templates that do not load", func(t *testing.T, c *config.Config) {
			c.Delivery.Direct.TemplatesDir = writeTemplates(t, map[string]string{"auth.sign_in_code/en/subject.txt": "x"})
		}, "delivery.direct.templates_dir"},
		{"password file missing", func(t *testing.T, c *config.Config) {
			c.Delivery.Direct.SMTP.PasswordFile = config.NewSecretFile(filepath.Join(t.TempDir(), "absent"))
		}, "delivery.direct.smtp.password_file"},
		{"password file empty", func(t *testing.T, c *config.Config) {
			writeTestFile(t, c.Delivery.Direct.SMTP.PasswordFile.Path(), "\n")
		},
			"delivery.direct.smtp.password_file"},
		{"token file missing", func(t *testing.T, c *config.Config) {
			c.Delivery.Direct.SMS.TokenFile = config.NewSecretFile(filepath.Join(t.TempDir(), "absent"))
		}, "delivery.direct.sms.token_file"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			cfg := directConfig(t, someTemplates(t))
			c.change(t, cfg)
			parts, problems, log := runLoadDirect(t, cfg)
			if parts != nil || strings.Join(problemPathsOf(problems), " ") != c.want {
				t.Errorf("loadDirect = %+v, %v; want one problem at %s", parts, problems, c.want)
			}
			for _, p := range problems {
				if strings.Contains(p.Message, secretMarker) {
					t.Errorf("problem %v holds a secret", p)
				}
			}
			if strings.Contains(log, secretMarker) {
				t.Errorf("a secret was logged:\n%s", log)
			}
		})
	}
}

// TestLoadDirectNoPhones: with calling_codes empty no new phone is allowed, so no gateway is needed.
// Phones verified before are still told of a support change (TDD-02 §7.2): a configured gateway is
// used, and a missing one is a warning, unless there is no phone type at all.
func TestLoadDirectNoPhones(t *testing.T) {
	t.Parallel()
	const noGateway = "no SMS gateway"
	for name, c := range map[string]struct {
		change       func(c *config.Config)
		sms, warning bool
		channels     string // the notice's channels without a template
	}{
		"no gateway":    {func(c *config.Config) { c.Delivery.Direct.SMS = config.SMS{} }, false, true, "email"},
		"gateway":       {func(*config.Config) {}, true, false, "email,sms"},
		"no phone type": {func(c *config.Config) { delete(c.Identifiers, "phone") }, false, false, "email"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := directConfig(t, someTemplates(t))
			p := cfg.Identifiers["phone"]
			p.CallingCodes = []string{}
			cfg.Identifiers["phone"] = p
			c.change(cfg)
			parts, problems, log := runLoadDirect(t, cfg)
			if len(problems) > 0 || parts == nil || parts.mail == nil || (parts.sms != nil) != c.sms {
				t.Fatalf("loadDirect = %+v, %v; want mail, and SMS %t", parts, problems, c.sms)
			}
			if strings.Contains(log, noGateway) != c.warning {
				t.Errorf("warned of the gateway %t, want %t:\n%s", !c.warning, c.warning, log)
			}
			if !strings.Contains(log, "type=auth.notice_identifier_changed locale=en channels="+c.channels+"\n") {
				t.Errorf("no warning for the notice by %s:\n%s", c.channels, log)
			}
		})
	}
}

// TestExampleTemplatesComplete: the example templates cover every default message type by every
// channel it can go by, in en, and each renders with its purpose's variables.
func TestExampleTemplatesComplete(t *testing.T) {
	t.Parallel()
	tm, err := direct.LoadTemplates(os.DirFS(filepath.Join("..", "..", "testdata", "example", "templates")), "en")
	if err != nil {
		t.Fatal(err)
	}
	types, errs := message.NewTypes(nil)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for _, p := range message.Purposes() {
		spec, _ := message.SpecOf(p)
		channels := []message.Channel{spec.Channel}
		if spec.Channel == "" {
			channels = []message.Channel{message.Email, message.SMS}
		}
		if p.ToAll() {
			channels = append(channels, message.SMS)
		}
		// A purpose that carries a code or a link carries one of them.
		sets := [][]string{spec.Variables}
		if spec.Secret == message.CodeOrLink {
			sets = [][]string{{"code"}, {"link"}}
		}
		for _, ch := range channels {
			typ := types.Type(p)
			if !tm.Has(typ, "en", ch) {
				t.Errorf("%s: no en template by %s", typ, ch)
				continue
			}
			for _, set := range sets {
				vars := map[string]any{}
				for _, v := range set {
					vars[v] = "sample-" + v
				}
				if p == message.NoticeRecoveryCodes {
					vars["remaining_codes"] = 3
				}
				r, err := tm.Render(typ, "en", ch, vars)
				if err != nil {
					t.Errorf("%s by %s with %v: %v", typ, ch, set, err)
					continue
				}
				if r.Text == "" || ch == message.Email && (r.Subject == "" || r.HTML == "") {
					t.Errorf("%s by %s: an empty part", typ, ch)
				}
				for _, v := range set {
					if v != "remaining_codes" && !strings.Contains(r.Text, "sample-"+v) {
						t.Errorf("%s by %s: the text does not show %s", typ, ch, v)
					}
				}
			}
		}
	}
}

// TestConfigCheckDirect: config check loads the direct adapter's templates and transports, and
// refuses a channel in use without its transport. It runs from the repository root.
func TestConfigCheckDirect(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	example, err := os.ReadFile("config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	write := func(smtp string, replace ...string) string {
		s := strings.Replace(string(example), "  adapter: notification ", "  adapter: direct ", 1)
		s = strings.Replace(s, `    smtp: { host: "", port: 587, from: "", username: "", password_file: "" }`, "    smtp: "+smtp, 1)
		s = strings.NewReplacer(replace...).Replace(s)
		path := filepath.Join(t.TempDir(), "direct.yaml")
		writeTestFile(t, path, s)
		return path
	}
	// The example has a phone type that allows no number, and no SMS gateway: a warning alone.
	out, err := runConfigCheck(t, write(`{ host: smtp.example.test, port: 465, from: "Example <no-reply@example.test>" }`))
	if err != nil || !strings.HasSuffix(out, "configuration OK\n") || strings.Count(out, "level=WARN") != 1 ||
		!strings.Contains(out, "no SMS gateway") {
		t.Errorf("config check = %v, want OK with a warning for the missing gateway\n%s", err, out)
	}
	out, err = runConfigCheck(t, write(`{ host: "", port: 587, from: "" }`))
	if !errors.Is(err, errConfigInvalid) || !strings.Contains(out, "  - delivery.direct.smtp.host: required: an identifier type is sent by email\n") {
		t.Errorf("config check = %v, want the missing mail server refused\n%s", err, out)
	}
	// A type with no template in the default locale is a warning: config check prints it and
	// passes, so an operator sees it before serve parks the type's messages.
	out, err = runConfigCheck(t, write(`{ host: smtp.example.test, port: 465, from: "Example <no-reply@example.test>" }`,
		"templates_dir: testdata/example/templates", "templates_dir: "+someTemplates(t)))
	if err != nil || !strings.HasSuffix(out, "configuration OK\n") ||
		!strings.Contains(out, "level=WARN") || !strings.Contains(out, "type=auth.notice_password_changed") {
		t.Errorf("config check = %v, want OK with a warning for the missing templates\n%s", err, out)
	}
	if strings.Contains(out, "time=") {
		t.Errorf("config check printed a log time:\n%s", out)
	}
}

package direct_test

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/arafat-hasan/auth1/internal/adapters/delivery/direct"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// tmplFS is a templates directory: an email type in en and fr, an SMS type in en, a type with both
// channels, and hidden entries as a Kubernetes ConfigMap mount has them.
func tmplFS() fstest.MapFS {
	f := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	return fstest.MapFS{
		"auth.email_verification_link/en/subject.txt": f("Verify {{.address}}"),
		"auth.email_verification_link/en/body.txt":    f("Open {{.link}}"),
		"auth.email_verification_link/en/body.html":   f(`<a href="{{.link}}">{{.name}}</a>`),
		"auth.email_verification_link/fr/subject.txt": f("Vérifiez"),
		"auth.email_verification_link/fr/body.txt":    f("Ouvrez {{.link}}"),
		"auth.email_verification_link/fr/body.html":   f(`<a href="{{.link}}">ouvrir</a>`),
		"auth.phone_verification_code/en/sms.txt":     f("Your code is {{.code}}"),
		"auth.sign_in_code/en/sms.txt":                f("Sign-in code {{.code}}"),
		"auth.sign_in_code/en/subject.txt":            f("Your sign-in code"),
		"auth.sign_in_code/en/body.txt":               f("Code {{.code}}"),
		"auth.sign_in_code/en/body.html":              f("<p>Code {{.code}}</p>"),
		"..data/ignored.txt":                          f("{{"),
		"auth.sign_in_code/.hidden":                   f("{{"),
	}
}

func load(t *testing.T, fsys fstest.MapFS) *direct.Templates {
	t.Helper()
	tm, err := direct.LoadTemplates(fsys, "en")
	if err != nil {
		t.Fatalf("LoadTemplates: %v", err)
	}
	return tm
}

func TestRenderEmail(t *testing.T) {
	tm := load(t, tmplFS())
	r, err := tm.Render("auth.email_verification_link", "en", message.Email,
		map[string]any{"address": "a@example.com", "link": "https://x/verify#token=t", "name": "Ann"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Subject != "Verify a@example.com" || r.Text != "Open https://x/verify#token=t" ||
		r.HTML != `<a href="https://x/verify#token=t">Ann</a>` {
		t.Errorf("rendered %q / %q / %q", r.Subject, r.Text, r.HTML)
	}
}

func TestRenderSMS(t *testing.T) {
	tm := load(t, tmplFS())
	r, err := tm.Render("auth.phone_verification_code", "en", message.SMS, map[string]any{"code": "123456"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Text != "Your code is 123456" || r.Subject != "" || r.HTML != "" {
		t.Errorf("rendered %q / %q / %q", r.Subject, r.Text, r.HTML)
	}
	// A type with both channels renders the one asked for.
	if r, err := tm.Render("auth.sign_in_code", "en", message.Email, map[string]any{"code": "1"}); err != nil || r.Subject != "Your sign-in code" {
		t.Errorf("email of a two-channel type: %q, %v", r.Subject, err)
	}
	if r, err := tm.Render("auth.sign_in_code", "en", message.SMS, map[string]any{"code": "1"}); err != nil || r.Text != "Sign-in code 1" {
		t.Errorf("SMS of a two-channel type: %q, %v", r.Text, err)
	}
}

func TestRenderLocaleFallback(t *testing.T) {
	tm := load(t, tmplFS())
	vars := map[string]any{"code": "123456"}
	for _, locale := range []string{"de", "", "fr"} { // fr has no SMS template for this type
		r, err := tm.Render("auth.phone_verification_code", locale, message.SMS, vars)
		if err != nil || r.Text != "Your code is 123456" {
			t.Errorf("locale %q: %q, %v; want the en template", locale, r.Text, err)
		}
	}
	r, err := tm.Render("auth.email_verification_link", "fr", message.Email, map[string]any{"link": "L"})
	if err != nil || r.Subject != "Vérifiez" {
		t.Errorf("fr: %q, %v; want the fr template", r.Subject, err)
	}
}

func TestRenderNoTemplate(t *testing.T) {
	tm := load(t, tmplFS())
	for _, c := range []struct {
		typ string
		ch  message.Channel
	}{
		{"auth.notice_password_changed", message.Email},
		{"auth.phone_verification_code", message.Email},
		{"auth.email_verification_link", message.SMS},
	} {
		if _, err := tm.Render(c.typ, "en", c.ch, nil); !errors.Is(err, direct.ErrNoTemplate) {
			t.Errorf("%s by %s: %v, want ErrNoTemplate", c.typ, c.ch, err)
		}
	}
}

func TestHas(t *testing.T) {
	tm := load(t, tmplFS())
	for _, c := range []struct {
		typ    string
		locale string
		ch     message.Channel
		want   bool
	}{
		{"auth.email_verification_link", "en", message.Email, true},
		{"auth.email_verification_link", "en", message.SMS, false},
		{"auth.email_verification_link", "de", message.Email, false},
		{"auth.sign_in_code", "en", message.SMS, true},
		{"auth.unknown", "en", message.Email, false},
	} {
		if got := tm.Has(c.typ, c.locale, c.ch); got != c.want {
			t.Errorf("Has(%s, %s, %s) = %v, want %v", c.typ, c.locale, c.ch, got, c.want)
		}
	}
}

func TestLoadRefuses(t *testing.T) {
	f := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	for name, c := range map[string]struct {
		fsys fstest.MapFS
		want string
	}{
		"email set without body.txt": {fstest.MapFS{
			"t/en/subject.txt": f("s"), "t/en/body.html": f("h"),
		}, "t/en"},
		"email set without body.html": {fstest.MapFS{
			"t/en/subject.txt": f("s"), "t/en/body.txt": f("b"),
		}, "t/en"},
		"locale without templates": {fstest.MapFS{"t/en/notes.md": f("x")}, "t/en"},
		"unknown file":             {fstest.MapFS{"t/en/sms.txt": f("x"), "t/en/body.htm": f("x")}, "body.htm"},
		"malformed text":           {fstest.MapFS{"t/en/sms.txt": f("{{.code")}, "t/en/sms.txt"},
		"malformed html":           {fstest.MapFS{"t/en/subject.txt": f("s"), "t/en/body.txt": f("b"), "t/en/body.html": f("{{if}}")}, "t/en/body.html"},
		"file where a type is":     {fstest.MapFS{"t": f("x")}, "t"},
		"file where a locale is":   {fstest.MapFS{"t/en": f("x")}, "t/en"},
		"empty":                    {fstest.MapFS{}, "no templates"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := direct.LoadTemplates(c.fsys, "en")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("LoadTemplates: %v, want an error naming %q", err, c.want)
			}
		})
	}
}

func TestRenderHTMLEscapes(t *testing.T) {
	tm := load(t, tmplFS())
	r, err := tm.Render("auth.email_verification_link", "en", message.Email,
		map[string]any{"address": "a", "link": `javascript:alert(1)`, "name": `<script>x</script>`})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(r.HTML, "<script>") || strings.Contains(r.HTML, "javascript:") {
		t.Errorf("HTML not escaped: %s", r.HTML)
	}
	if !strings.Contains(r.HTML, "&lt;script&gt;x&lt;/script&gt;") {
		t.Errorf("HTML %s: want the name escaped, as text", r.HTML)
	}
}

func TestRenderMissingVariable(t *testing.T) {
	tm := load(t, tmplFS())
	_, err := tm.Render("auth.email_verification_link", "en", message.Email, map[string]any{"link": "L"})
	if err == nil || errors.Is(err, direct.ErrNoTemplate) {
		t.Fatalf("Render without address and name: %v, want a render error", err)
	}
}

func TestRenderSubjectNewline(t *testing.T) {
	tm := load(t, tmplFS())
	for _, v := range []string{"a\r\nBcc: x@example.com", "a\nb", "a\rb"} {
		_, err := tm.Render("auth.email_verification_link", "en", message.Email,
			map[string]any{"address": v, "link": "L", "name": "N"})
		if err == nil {
			t.Errorf("subject from %q rendered", v)
		}
	}
}

func TestRenderErrorHoldsNoValue(t *testing.T) {
	tm := load(t, tmplFS())
	const marker = "SECRET-MARKER-123"
	_, err := tm.Render("auth.email_verification_link", "en", message.Email,
		map[string]any{"address": marker + "\nBcc: " + marker, "link": marker, "name": marker})
	if err == nil || strings.Contains(err.Error(), marker) {
		t.Errorf("error %v: want one without the value", err)
	}
	_, err = tm.Render("auth.email_verification_link", "en", message.Email, map[string]any{"link": marker})
	if err == nil || strings.Contains(err.Error(), marker) {
		t.Errorf("error %v: want one without the value", err)
	}
}

func TestRenderedRedacted(t *testing.T) {
	r := direct.Rendered{Subject: "S-MARK", Text: "T-MARK", HTML: "H-MARK"}
	var log bytes.Buffer
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "r", r)
	for _, s := range []string{fmt.Sprint(r), fmt.Sprintf("%v %+v %#v %s", r, r, r, r), log.String()} {
		if strings.Contains(s, "MARK") {
			t.Errorf("rendered text printed: %s", s)
		}
	}
}

// TestRenderDropsFinalLineBreak: an editor saves subject.txt and sms.txt with a final line break,
// which is not part of the subject or the SMS; a line break inside the subject is still refused.
func TestRenderDropsFinalLineBreak(t *testing.T) {
	f := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	tm := load(t, fstest.MapFS{
		"t/en/subject.txt": f("Hello {{.name}}\r\n"),
		"t/en/body.txt":    f("Body\n"),
		"t/en/body.html":   f("<p>Body</p>\n"),
		"t/en/sms.txt":     f("Code {{.name}}\n\n"),
	})
	r, err := tm.Render("t", "en", message.Email, map[string]any{"name": "Ann"})
	if err != nil || r.Subject != "Hello Ann" || r.Text != "Body\n" {
		t.Errorf("email: %q / %q, %v; want the subject without its line break, the body as it is", r.Subject, r.Text, err)
	}
	if r, err := tm.Render("t", "en", message.SMS, map[string]any{"name": "1"}); err != nil || r.Text != "Code 1" {
		t.Errorf("SMS: %q, %v; want no final line break", r.Text, err)
	}
	if _, err := tm.Render("t", "en", message.Email, map[string]any{"name": "Ann\nBcc: x"}); err == nil {
		t.Error("a line break inside the subject rendered")
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
	"github.com/arafat-hasan/auth1/internal/testing/smtptest"
)

// smsGateway is an HTTP SMS gateway that keeps the bodies it accepts, or answers 503 while
// refusing.
type smsGateway struct {
	url string

	mu       sync.Mutex
	refusing bool
	bodies   []map[string]string
}

func newSMSGateway(t *testing.T, refusing bool) *smsGateway {
	t.Helper()
	g := &smsGateway{refusing: refusing}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.refusing {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		g.bodies = append(g.bodies, body)
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(srv.Close)
	g.url = srv.URL + "/send"
	return g
}

// accept makes the gateway accept from now on.
func (g *smsGateway) accept() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.refusing = false
}

func (g *smsGateway) sent() []map[string]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]map[string]string(nil), g.bodies...)
}

// directEnv switches serve to the direct adapter: mail to s by STARTTLS as localhost, SMS to g
// (http, which development allows).
func directEnv(t *testing.T, s *smtptest.Server, g *smsGateway) []string {
	t.Helper()
	_, port, err := net.SplitHostPort(s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	env := []string{
		"AUTH1_DELIVERY_ADAPTER=direct",
		"AUTH1_DELIVERY_DIRECT_SMTP_HOST=localhost",
		"AUTH1_DELIVERY_DIRECT_SMTP_PORT=" + port,
		"AUTH1_DELIVERY_DIRECT_SMTP_FROM=no-reply@example.com",
	}
	if g != nil {
		env = append(env, "AUTH1_DELIVERY_DIRECT_SMS_URL="+g.url)
	}
	return env
}

// withRoots makes serve trust s's certificate.
func withRoots(s *smtptest.Server) func(*serveDeps) {
	return func(d *serveDeps) { d.smtpRootCAs = s.RootCAs() }
}

// waitFor polls cond for up to 15 s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// mailTo waits for a message to to and returns its subject, text and HTML.
func mailTo(t *testing.T, s *smtptest.Server, to string) (subject, text, html string) {
	t.Helper()
	var m smtptest.Message
	waitFor(t, "mail to "+to, func() bool {
		for _, got := range s.Messages() {
			if len(got.To) == 1 && got.To[0] == to {
				m = got
				return true
			}
		}
		return false
	})
	if !m.TLS {
		t.Error("mail sent without TLS")
	}
	msg, err := mail.ReadMessage(bytes.NewReader(m.Data))
	if err != nil {
		t.Fatal(err)
	}
	if subject, err = new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject")); err != nil {
		t.Fatal(err)
	}
	mt, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/alternative" {
		t.Fatalf("Content-Type %q (%v)", mt, err)
	}
	mr := multipart.NewReader(msg.Body, params["boundary"])
	for _, dst := range []*string{&text, &html} {
		p, err := mr.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(p) // the reader decodes quoted-printable
		if err != nil {
			t.Fatal(err)
		}
		*dst = string(b)
	}
	return subject, text, html
}

var (
	sixDigits = regexp.MustCompile(`\b\d{6}\b`)
	tokenLink = regexp.MustCompile(`https://www\.example\.com/account/verify#token=[A-Za-z0-9_-]+`)
)

// TestDirectRegistrationSMSCode: a phone registration's code goes by SMS through the gateway, and
// verifying with it succeeds.
func TestDirectRegistrationSMSCode(t *testing.T) {
	mailer := smtptest.New(t, smtptest.Options{TLS: smtptest.StartTLS})
	gateway := newSMSGateway(t, false)
	s := startRegServerWith(t, []func(*serveDeps){withRoots(mailer)}, directEnv(t, mailer, gateway)...)
	flowID, handle := s.register(t, `{"email":"ada@example.org","phone":"`+regPhone+`"}`)

	waitFor(t, "an SMS", func() bool { return len(gateway.sent()) > 0 })
	body := gateway.sent()[0]
	code := sixDigits.FindString(body["text"])
	if body["to"] != regPhone || code == "" {
		t.Fatalf("SMS %v: want the code to %s", body, regPhone)
	}
	s.verify(t, flowID, handle, code).want(t, http.StatusOK, "")
}

// TestDirectEmailLink: an email registration's link goes by email over STARTTLS, as
// multipart/alternative with the link in the text and in the HTML.
func TestDirectEmailLink(t *testing.T) {
	mailer := smtptest.New(t, smtptest.Options{TLS: smtptest.StartTLS})
	s := startRegServerWith(t, []func(*serveDeps){withRoots(mailer)}, directEnv(t, mailer, newSMSGateway(t, false))...)
	s.register(t, `{"email":"ada@example.org"}`)

	subject, text, html := mailTo(t, mailer, "ada@example.org")
	link := tokenLink.FindString(text)
	if subject != "Verify your email address" || link == "" || !strings.Contains(html, `href="`+link+`"`) {
		t.Errorf("mail %q:\n%s\n%s\nwant the verification link in both parts", subject, text, html)
	}
	token := strings.TrimPrefix(link[strings.Index(link, "#"):], "#token=")
	s.post(t, "/v1/verification-links/confirm", `{"token":"`+token+`"}`).want(t, http.StatusOK, "")
}

// insertDelivery commits a delivery row as the use cases would.
func insertDelivery(t *testing.T, dsn string, req app.DeliveryRequest) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dsn")
	writeFile(t, path, pgtest.As(t, dsn, pgtest.App))
	db, err := postgres.Open(config.Database{DSNFile: config.NewSecretFile(path), MaxConns: 2}, config.EnvDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	uow := postgres.NewUnitOfWork(db, 5*time.Second, noop.NewTracerProvider())
	outbox := postgres.NewOutbox(db, system.UUIDv7{})
	if err := uow.Do(t.Context(), func(ctx context.Context) error {
		return outbox.Delivery(ctx, uuid.Nil, req)
	}); err != nil {
		t.Fatal(err)
	}
}

// noticeIn sends a password-changed notice in locale through serve with the direct adapter, the
// resolver answering every reference (the recipient ada@example.org), and returns the mail.
func noticeIn(t *testing.T, locale string) (subject, text string) {
	t.Helper()
	mailer := smtptest.New(t, smtptest.Options{TLS: smtptest.StartTLS})
	dsn := pgtest.DSN(t)
	startServe(t, append(append(dsnEnv(t, dsn), promoteAtOnce), directEnv(t, mailer, nil)...),
		withRoots(mailer), func(d *serveDeps) { d.resolver = resolveAll{} })
	insertDelivery(t, dsn, app.DeliveryRequest{
		Type: "auth.notice_password_changed", Channel: "email", Locale: locale,
		Recipient: app.IdentifierRef(uuid.New()), Variables: map[string]any{"how": "reset", "occurred_at": "2026-12-10T09:00:00Z"},
	})
	subject, text, _ = mailTo(t, mailer, "ada@example.org")
	return subject, text
}

// TestDirectNotice: a security notice goes by email.
func TestDirectNotice(t *testing.T) {
	subject, text := noticeIn(t, "en")
	if subject != "Your password was changed" || !strings.Contains(text, "2026-12-10T09:00:00Z (reset)") {
		t.Errorf("notice %q:\n%s", subject, text)
	}
}

// TestDirectLocaleFallback: a message in a locale with no templates uses the default locale's.
func TestDirectLocaleFallback(t *testing.T) {
	if subject, _ := noticeIn(t, "de"); subject != "Your password was changed" {
		t.Errorf("subject %q, want the en template's", subject)
	}
}

// captureStdout sends os.Stdout, where serve logs, to a buffer until the test ends. Serve tests
// change directory, so none runs in parallel.
func captureStdout(t *testing.T) func() string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	var (
		mu  sync.Mutex
		buf bytes.Buffer
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		chunk := make([]byte, 4096)
		for {
			n, err := r.Read(chunk)
			mu.Lock()
			buf.Write(chunk[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		os.Stdout = orig
		_ = w.Close()
		<-done
		_ = r.Close()
	})
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return buf.String()
	}
}

// TestDirectNothingResolvedLogged: after a registration by SMS and email, whose SMS the gateway
// refuses until its last_error is seen, neither the logs nor any outbox row's last_error holds the code, the link,
// the address, the number or the rendered text (G-6).
func TestDirectNothingResolvedLogged(t *testing.T) {
	logs := captureStdout(t)
	mailer := smtptest.New(t, smtptest.Options{TLS: smtptest.StartTLS})
	gateway := newSMSGateway(t, true)
	s := startRegServerWith(t, []func(*serveDeps){withRoots(mailer)}, directEnv(t, mailer, gateway)...)
	s.register(t, `{"email":"ada@example.org","phone":"`+regPhone+`"}`)

	// A refusal's last_error stands until a retry succeeds and clears it.
	var lastErrors []string
	waitFor(t, "the refused SMS's last_error", func() bool {
		lastErrors = deliveryLastErrors(t, s)
		return strings.Contains(strings.Join(lastErrors, "\n"), "sms: gateway answered 503")
	})
	gateway.accept()
	waitFor(t, "an SMS after a refused one", func() bool { return len(gateway.sent()) > 0 })
	sms := gateway.sent()[0]["text"]
	subject, text, _ := mailTo(t, mailer, "ada@example.org")
	link := tokenLink.FindString(text)
	code := sixDigits.FindString(sms)
	if link == "" || code == "" {
		t.Fatalf("no link in %q or no code in %q", text, sms)
	}

	lastErrors = append(lastErrors, deliveryLastErrors(t, s)...)
	haystack := logs() + "\n" + strings.Join(lastErrors, "\n")
	for _, secret := range []string{code, link, strings.TrimPrefix(link, "https://"), "ada@example.org", regPhone, "7400123456", subject, sms} {
		if strings.Contains(haystack, secret) {
			t.Errorf("%q appears in the logs or a last_error", secret)
		}
	}
}

// deliveryLastErrors returns every delivery row's last_error, "" for none.
func deliveryLastErrors(t *testing.T, s regServer) []string {
	t.Helper()
	rows, err := s.db.QueryContext(t.Context(), `SELECT coalesce(last_error, '') FROM outbox WHERE destination = 'delivery'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

package direct_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/adapters/delivery/direct"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/testing/smtptest"
)

var rendered = direct.Rendered{Subject: "Vérifiez votre adresse", Text: "Open https://x/verify#token=t", HTML: `<a href="https://x/verify#token=t">open</a>`}

// newMail returns a transport for s: host localhost on port (465 means implicit TLS), dialling s.
func newMail(t *testing.T, s *smtptest.Server, port int, edit ...func(*direct.MailOptions)) *direct.Mail {
	t.Helper()
	o := direct.MailOptions{
		Host: "localhost", Port: port, From: mail.Address{Name: "Example", Address: "no-reply@example.com"},
		RootCAs: s.RootCAs(), Dial: s.Addr(),
	}
	for _, e := range edit {
		e(&o)
	}
	m, err := direct.NewMail(o)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func sendMail(t *testing.T, m *direct.Mail, to string) app.DeliveryOutcome {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return m.Send(ctx, "0192a7f0-0000-7000-8000-000000000001:2", to, rendered)
}

func TestMailStartTLS(t *testing.T) {
	s := smtptest.New(t, smtptest.Options{TLS: smtptest.StartTLS})
	if out := sendMail(t, newMail(t, s, 587), "ann@example.org"); out.Result != app.DeliverySent {
		t.Fatalf("outcome %+v, want sent", out)
	}
	msgs := s.Messages()
	if len(msgs) != 1 {
		t.Fatalf("%d messages, want 1", len(msgs))
	}
	got := msgs[0]
	if !got.TLS || got.From != "no-reply@example.com" || len(got.To) != 1 || got.To[0] != "ann@example.org" {
		t.Errorf("envelope %+v", got)
	}
	msg, err := mail.ReadMessage(strings.NewReader(string(got.Data)))
	if err != nil {
		t.Fatal(err)
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if err != nil || subject != rendered.Subject {
		t.Errorf("subject %q (%v)", subject, err)
	}
	if id := msg.Header.Get("Message-Id"); id != "<0192a7f0-0000-7000-8000-000000000001.2@example.com>" {
		t.Errorf("Message-ID %q", id)
	}
	if from, err := msg.Header.AddressList("From"); err != nil || from[0].Address != "no-reply@example.com" || from[0].Name != "Example" {
		t.Errorf("From %v (%v)", from, err)
	}
	if to := msg.Header.Get("To"); to != "<ann@example.org>" && to != "ann@example.org" {
		t.Errorf("To %q", to)
	}
	if msg.Header.Get("Date") == "" || msg.Header.Get("Mime-Version") != "1.0" {
		t.Errorf("headers %v", msg.Header)
	}
	mt, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/alternative" {
		t.Fatalf("Content-Type %q (%v)", mt, err)
	}
	mr := multipart.NewReader(msg.Body, params["boundary"])
	for _, want := range []struct{ typ, body string }{{"text/plain", rendered.Text}, {"text/html", rendered.HTML}} {
		p, err := mr.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		if ct, _, _ := mime.ParseMediaType(p.Header.Get("Content-Type")); ct != want.typ {
			t.Errorf("part type %q, want %q", ct, want.typ)
		}
		var body []byte
		if p.Header.Get("Content-Transfer-Encoding") == "quoted-printable" {
			body, err = io.ReadAll(quotedprintable.NewReader(p))
		} else {
			body, err = io.ReadAll(p) // multipart.Reader decodes quoted-printable itself
		}
		if err != nil || string(body) != want.body {
			t.Errorf("%s body %q (%v), want %q", want.typ, body, err, want.body)
		}
	}
	if _, err := mr.NextPart(); err != io.EOF {
		t.Errorf("a third part: %v", err)
	}
}

func TestMailImplicitTLS(t *testing.T) {
	s := smtptest.New(t, smtptest.Options{TLS: smtptest.Implicit})
	if out := sendMail(t, newMail(t, s, 465), "ann@example.org"); out.Result != app.DeliverySent {
		t.Fatalf("outcome %+v, want sent", out)
	}
	if msgs := s.Messages(); len(msgs) != 1 || !msgs[0].TLS {
		t.Fatalf("messages %v, want one over TLS", len(msgs))
	}
}

func TestMailNoStartTLS(t *testing.T) {
	s := smtptest.New(t, smtptest.Options{TLS: smtptest.None})
	out := sendMail(t, newMail(t, s, 587), "ann@example.org")
	if out.Result != app.DeliveryParked {
		t.Errorf("outcome %+v, want parked", out)
	}
	for _, c := range s.Commands() {
		if strings.HasPrefix(c, "MAIL") || strings.HasPrefix(c, "AUTH") {
			t.Errorf("sent %q to a server without STARTTLS", c)
		}
		if c == "STARTTLS" {
			t.Error("tried STARTTLS on a server that does not offer it")
		}
	}
}

func TestMailBadCertificate(t *testing.T) {
	for _, port := range []int{587, 465} {
		mode := smtptest.StartTLS
		if port == 465 {
			mode = smtptest.Implicit
		}
		s := smtptest.New(t, smtptest.Options{TLS: mode, Auth: true})
		m := newMail(t, s, port, func(o *direct.MailOptions) {
			o.RootCAs = x509.NewCertPool()
			o.Username, o.Password = "user", "pass"
		})
		if out := sendMail(t, m, "ann@example.org"); out.Result != app.DeliveryRetry {
			t.Errorf("port %d: outcome %+v, want retry", port, out)
		}
		for _, c := range s.Commands() {
			if strings.HasPrefix(c, "MAIL") || strings.HasPrefix(c, "AUTH") {
				t.Errorf("port %d: sent %q over an unverified connection", port, c)
			}
		}
	}
}

func TestMailAuth(t *testing.T) {
	s := smtptest.New(t, smtptest.Options{TLS: smtptest.StartTLS, Auth: true})
	m := newMail(t, s, 587, func(o *direct.MailOptions) { o.Username, o.Password = "mailer", "s3cret" })
	if out := sendMail(t, m, "ann@example.org"); out.Result != app.DeliverySent {
		t.Fatalf("outcome %+v, want sent", out)
	}
	if got := s.Messages()[0]; got.User != "mailer" || got.Password != "s3cret" {
		t.Errorf("authenticated as %q", got.User)
	}
}

func TestMailReplies(t *testing.T) {
	for _, c := range []struct {
		cmd  string
		code int
		want app.DeliveryResult
	}{
		{"MAIL", 451, app.DeliveryRetry},
		{"RCPT", 450, app.DeliveryRetry},
		{"RCPT", 550, app.DeliveryParked},
		{"DATA", 554, app.DeliveryParked},
		{"END-DATA", 452, app.DeliveryRetry},
		{"END-DATA", 552, app.DeliveryParked},
		{"AUTH", 535, app.DeliveryParked},
		{"AUTH", 454, app.DeliveryRetry},
		{"EHLO", 421, app.DeliveryRetry},
		{"STARTTLS", 454, app.DeliveryRetry},
		{"STARTTLS", 554, app.DeliveryParked},
	} {
		t.Run(c.cmd+" "+strconv.Itoa(c.code), func(t *testing.T) {
			const marker = "SERVER-TEXT-MARKER ann@example.org"
			s := smtptest.New(t, smtptest.Options{TLS: smtptest.StartTLS, Auth: true, Reply: func(cmd string) (int, string) {
				if strings.HasPrefix(cmd, c.cmd) || c.cmd == "EHLO" && strings.HasPrefix(cmd, "HELO") { // net/smtp falls back to HELO
					return c.code, marker
				}
				return 0, ""
			}})
			m := newMail(t, s, 587, func(o *direct.MailOptions) { o.Username, o.Password = "u", "p" })
			out := sendMail(t, m, "ann@example.org")
			if out.Result != c.want {
				t.Errorf("outcome %+v, want %v", out, c.want)
			}
			if strings.Contains(out.Reason, "MARKER") || strings.Contains(out.Reason, "ann@") || out.Reason == "" {
				t.Errorf("reason %q: want a fixed text without the server's or the address", out.Reason)
			}
			if len(s.Messages()) != 0 {
				t.Error("a message was accepted")
			}
			if c.cmd == "STARTTLS" {
				for _, cmd := range s.Commands() {
					if strings.HasPrefix(cmd, "MAIL") || strings.HasPrefix(cmd, "AUTH") {
						t.Errorf("sent %q after STARTTLS was refused", cmd)
					}
				}
			}
		})
	}
}

func TestMailConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	m, err := direct.NewMail(direct.MailOptions{Host: "localhost", Port: 587,
		From: mail.Address{Address: "no-reply@example.com"}, Dial: addr})
	if err != nil {
		t.Fatal(err)
	}
	if out := sendMail(t, m, "ann@example.org"); out.Result != app.DeliveryRetry || strings.Contains(out.Reason, "127.0.0.1") {
		t.Errorf("outcome %+v, want retry without the address", out)
	}
}

// TestMailHangBounded: a server that stops answering at any stage holds the sender no longer than
// its context, and the send is a retry. A hang at a command blocks the server's reply to it; the
// cases on port 465 hang after the connection has become TLS.
func TestMailHangBounded(t *testing.T) {
	for _, c := range []struct {
		name string
		port int
		at   string // the command whose reply never comes; "" hangs before the greeting
	}{
		{"greeting", 587, ""},
		{"handshake 465", 465, ""},
		{"EHLO", 587, "EHLO"},
		{"STARTTLS", 587, "STARTTLS"},
		{"MAIL", 587, "MAIL"},
		{"MAIL 465", 465, "MAIL"},
		{"END-DATA", 587, "END-DATA"},
	} {
		t.Run(c.name, func(t *testing.T) {
			mode := smtptest.StartTLS
			if c.port == 465 {
				mode = smtptest.Implicit
			}
			release := make(chan struct{})
			s := smtptest.New(t, smtptest.Options{TLS: mode, Reply: func(cmd string) (int, string) {
				if c.at != "" && strings.HasPrefix(cmd, c.at) {
					<-release
				}
				return 0, ""
			}})
			t.Cleanup(func() { close(release) }) // before the server's own cleanup, which waits for it
			if c.at == "" {
				s.Hang()
			}
			m := newMail(t, s, c.port)
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			out := m.Send(ctx, "r:1", "ann@example.org", rendered)
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("Send took %v against a hanging server", d)
			}
			if out.Result != app.DeliveryRetry || out.Reason != "smtp: timed out" {
				t.Errorf("outcome %+v, want a retry that timed out", out)
			}
			if len(s.Messages()) != 0 {
				t.Error("a message was accepted")
			}
		})
	}
}

func TestMailHeaderInjection(t *testing.T) {
	s := smtptest.New(t, smtptest.Options{TLS: smtptest.StartTLS})
	m := newMail(t, s, 587)
	for _, to := range []string{"ann@example.org\r\nBcc: eve@example.org", "ann@example.org\n", "Ann <ann@example.org>", "not an address", ""} {
		if out := sendMail(t, m, to); out.Result != app.DeliveryParked || strings.Contains(out.Reason, "ann@") {
			t.Errorf("to %q: outcome %+v, want parked without the address", to, out)
		}
	}
	bad := rendered
	bad.Subject = "a\r\nBcc: eve@example.org"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if out := m.Send(ctx, "r:1", "ann@example.org", bad); out.Result != app.DeliveryParked {
		t.Errorf("subject with CRLF: outcome %+v, want parked", out)
	}
	if n := len(s.Commands()); n != 0 {
		t.Errorf("%d commands sent for refused messages", n)
	}
}

func TestNewMailRefuses(t *testing.T) {
	from := mail.Address{Address: "no-reply@example.com"}
	for name, o := range map[string]direct.MailOptions{
		"no host":       {Port: 587, From: from},
		"port 0":        {Host: "h", Port: 0, From: from},
		"port too high": {Host: "h", Port: 70000, From: from},
		"no from":       {Host: "h", Port: 587},
		"from with CR":  {Host: "h", Port: 587, From: mail.Address{Address: "a@b\r"}},
		"password only": {Host: "h", Port: 587, From: from, Password: "p"},
	} {
		if _, err := direct.NewMail(o); err == nil {
			t.Errorf("%s: NewMail succeeded", name)
		}
	}
}

// TestMailRedacted: the transport and its options print and log without the password.
func TestMailRedacted(t *testing.T) {
	o := direct.MailOptions{Host: "smtp.example.com", Port: 587, From: mail.Address{Address: "no-reply@example.com"},
		Username: "mailer", Password: "PW-MARK"}
	m, err := direct.NewMail(o)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "m", m, "o", o)
	for _, s := range []string{
		fmt.Sprint(m, o), fmt.Sprintf("%v %+v %#v %s", m, m, m, m), fmt.Sprintf("%v %+v %#v %s", *m, *m, *m, *m),
		fmt.Sprintf("%v %+v %#v %s", o, o, o, o), fmt.Sprintf("%+v", &o), log.String(),
	} {
		if strings.Contains(s, "PW-MARK") {
			t.Errorf("password printed: %s", s)
		}
	}
	if !strings.Contains(fmt.Sprint(m), "smtp.example.com") {
		t.Errorf("%v: want the host", m)
	}
}

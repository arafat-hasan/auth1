package direct

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/arafat-hasan/auth1/internal/app"
)

// implicitTLSPort is the SMTP submission port that speaks TLS from the first byte (RFC 8314).
const implicitTLSPort = 465

// MailOptions configure the SMTP transport (delivery.direct.smtp).
type MailOptions struct {
	// Host and Port are the mail server; port 465 means implicit TLS, any other STARTTLS.
	Host string
	Port int
	// From is the sender, in the envelope and the From header.
	From mail.Address
	// Username and Password, both or neither, authenticate with AUTH PLAIN over TLS.
	Username, Password string
	// RootCAs verify the server's certificate; nil uses the system roots.
	RootCAs *x509.CertPool
	// Dial, when set, is the address dialled instead of Host:Port; the certificate is still
	// checked for Host. Tests use it.
	Dial string
	// Now gives the Date header; nil is time.Now.
	Now func() time.Time
}

// Mail sends rendered messages by SMTP with mandatory TLS (TDD-06 §8.2). It holds no connection
// between sends and is safe for concurrent use.
type Mail struct {
	o        MailOptions
	addr     string
	implicit bool
	tls      *tls.Config
	domain   string // the From address's domain, for Message-ID
}

// NewMail returns the transport, or an error for a missing host, a port outside 1 to 65535, a
// From that is not an address, or a username and password not given together.
func NewMail(o MailOptions) (*Mail, error) {
	switch {
	case o.Host == "":
		return nil, errors.New("smtp: no host")
	case o.Port < 1 || o.Port > 65535:
		return nil, fmt.Errorf("smtp: port %d is outside 1 to 65535", o.Port)
	case (o.Username == "") != (o.Password == ""):
		return nil, errors.New("smtp: a username and a password go together")
	case strings.ContainsAny(o.From.Name, "\r\n"):
		return nil, errors.New("smtp: the sender's name holds a line break")
	}
	if !plainAddress(o.From.Address) {
		return nil, errors.New("smtp: the sender is not an address")
	}
	_, domain, _ := strings.Cut(o.From.Address, "@")
	if o.Now == nil {
		o.Now = time.Now
	}
	addr := o.Dial
	if addr == "" {
		addr = net.JoinHostPort(o.Host, strconv.Itoa(o.Port))
	}
	return &Mail{
		o: o, addr: addr, implicit: o.Port == implicitTLSPort, domain: domain,
		tls: &tls.Config{ServerName: o.Host, RootCAs: o.RootCAs, MinVersion: tls.VersionTLS12},
	}, nil
}

// plainAddress reports whether s is a bare address, as net/mail parses it, with no line break.
func plainAddress(s string) bool {
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return false
	}
	a, err := mail.ParseAddress(s)
	return err == nil && a.Name == "" && a.Address == s
}

// The reasons of the outcomes: fixed texts, never the server's reply or an address (G-6).
const (
	reasonMailRecipient = "smtp: the recipient is not an address"
	reasonMailMessage   = "smtp: the message could not be built"
	reasonMailConnect   = "smtp: connection failed"
	reasonMailTLS       = "smtp: TLS failed"
	reasonMailNoTLS     = "smtp: the server does not offer STARTTLS"
	reasonMailTimeout   = "smtp: timed out"
)

// Send sends r to the address to, once, under ctx: the dial, the TLS handshake and every command.
// A reply of 400 to 499, a broken connection or a TLS failure is a retry; a reply of 500 or
// more, or a server without STARTTLS, is parked (TDD-06 §3.2, §8.2). Only EHLO and STARTTLS go
// before the connection is verified TLS: no AUTH, MAIL FROM or message data.
func (m *Mail) Send(ctx context.Context, requestID, to string, r Rendered) app.DeliveryOutcome {
	if !plainAddress(to) {
		return parked(reasonMailRecipient)
	}
	data, err := m.build(requestID, to, r)
	if err != nil {
		return parked(reasonMailMessage)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", m.addr)
	if err != nil {
		return failed(ctx, "connect", err)
	}
	// The context bounds every read and write: a hanging server cannot hold the sender. Closing
	// the raw connection also ends a TLS one over it; conn itself is reassigned below.
	raw := conn
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if m.implicit {
		tc := tls.Client(conn, m.tls)
		if err := tc.HandshakeContext(ctx); err != nil {
			return failedTLS(ctx, err)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, m.o.Host)
	if err != nil {
		return failed(ctx, "greeting", err)
	}
	defer func() { _ = c.Close() }()
	if !m.implicit {
		if err := c.Hello("localhost"); err != nil {
			return failed(ctx, "ehlo", err)
		}
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return parked(reasonMailNoTLS)
		}
		if err := c.StartTLS(m.tls); err != nil {
			var te *textproto.Error
			if errors.As(err, &te) {
				return failed(ctx, "starttls", err)
			}
			return failedTLS(ctx, err)
		}
	}
	if m.o.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", m.o.Username, m.o.Password, m.o.Host)); err != nil {
			return failed(ctx, "auth", err)
		}
	}
	if err := c.Mail(m.o.From.Address); err != nil {
		return failed(ctx, "mail", err)
	}
	if err := c.Rcpt(to); err != nil {
		return failed(ctx, "rcpt", err)
	}
	w, err := c.Data()
	if err != nil {
		return failed(ctx, "data", err)
	}
	if _, err := w.Write(data); err != nil {
		return failed(ctx, "data", err)
	}
	if err := w.Close(); err != nil {
		return failed(ctx, "data", err)
	}
	// The message is accepted; a failed QUIT changes nothing.
	_ = c.Quit()
	return app.DeliveryOutcome{Result: app.DeliverySent}
}

func parked(reason string) app.DeliveryOutcome {
	return app.DeliveryOutcome{Result: app.DeliveryParked, Reason: reason}
}

// failedTLS is a TLS handshake that failed: a retry, since a certificate may be renewed.
func failedTLS(ctx context.Context, err error) app.DeliveryOutcome {
	if timedOut(ctx, err) {
		return app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: reasonMailTimeout}
	}
	return app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: reasonMailTLS}
}

// failed classifies a failure at stage by its reply code alone: 500 and up parked, anything else
// a retry. The server's text is not kept.
func failed(ctx context.Context, stage string, err error) app.DeliveryOutcome {
	var te *textproto.Error
	switch {
	case errors.As(err, &te) && te.Code >= 500:
		return parked(fmt.Sprintf("smtp: %s refused (%d)", stage, te.Code))
	case errors.As(err, &te) && te.Code >= 400:
		return app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: fmt.Sprintf("smtp: %s deferred (%d)", stage, te.Code)}
	case timedOut(ctx, err):
		return app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: reasonMailTimeout}
	}
	return app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: reasonMailConnect}
}

// timedOut reports whether ctx ended or err is the connection's deadline, which is ctx's and can
// pass a moment before ctx reports it.
func timedOut(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded)
}

// build writes the message: headers, then multipart/alternative with the text and the HTML,
// each quoted-printable. Message-ID is the request id's, so a send repeated after a lost lease
// carries the same one.
func (m *Mail) build(requestID, to string, r Rendered) ([]byte, error) {
	if strings.ContainsAny(r.Subject, "\r\n") {
		return nil, errors.New("subject holds a line break")
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, part := range []struct{ typ, text string }{{"text/plain", r.Text}, {"text/html", r.HTML}} {
		w, err := mw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {part.typ + "; charset=utf-8"},
			"Content-Transfer-Encoding": {"quoted-printable"},
		})
		if err != nil {
			return nil, err
		}
		qp := quotedprintable.NewWriter(w)
		if _, err := qp.Write([]byte(part.text)); err != nil {
			return nil, err
		}
		if err := qp.Close(); err != nil {
			return nil, err
		}
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	header := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	header("From", m.o.From.String())
	header("To", (&mail.Address{Address: to}).String())
	header("Subject", mime.QEncoding.Encode("utf-8", r.Subject))
	header("Date", m.o.Now().UTC().Format(time.RFC1123Z))
	header("Message-ID", "<"+messageIDLeft(requestID)+"@"+m.domain+">")
	header("MIME-Version", "1.0")
	header("Content-Type", mime.FormatMediaType("multipart/alternative", map[string]string{"boundary": mw.Boundary()}))
	b.WriteString("\r\n")
	b.Write(body.Bytes())
	return b.Bytes(), nil
}

// messageIDLeft makes requestID a Message-ID's left part: letters, digits, '-' and '.', any other
// character (the ':' of <challenge id>:<send number>) written as '.'.
func messageIDLeft(requestID string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' {
			return r
		}
		return '.'
	}, requestID)
}

// String describes the options without the password.
func (o MailOptions) String() string {
	password := ""
	if o.Password != "" {
		password = "[redacted]"
	}
	return fmt.Sprintf("MailOptions{Host: %s, Port: %d, From: %s, Username: %s, Password: %s}",
		o.Host, o.Port, o.From.Address, o.Username, password)
}

// GoString is String.
func (o MailOptions) GoString() string { return o.String() }

// Format writes String for every verb.
func (o MailOptions) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, o.String()) }

// LogValue implements slog.LogValuer with String.
func (o MailOptions) LogValue() slog.Value { return slog.StringValue(o.String()) }

// String describes the transport without the password.
func (m Mail) String() string { return "Mail{" + m.o.String() + "}" }

// GoString is String.
func (m Mail) GoString() string { return m.String() }

// Format writes String for every verb.
func (m Mail) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, m.String()) }

// LogValue implements slog.LogValuer with String.
func (m Mail) LogValue() slog.Value { return slog.StringValue(m.String()) }

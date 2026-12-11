package smtptest_test

import (
	"crypto/tls"
	"net"
	"net/smtp"
	"strings"
	"testing"

	"github.com/arafat-hasan/auth1/internal/testing/smtptest"
)

func send(t *testing.T, s *smtptest.Server, implicit bool, auth smtp.Auth) error {
	t.Helper()
	tlsConf := &tls.Config{RootCAs: s.RootCAs(), ServerName: "localhost", MinVersion: tls.VersionTLS12}
	var conn net.Conn
	var err error
	if implicit {
		conn, err = tls.Dial("tcp", s.Addr(), tlsConf)
	} else {
		conn, err = net.Dial("tcp", s.Addr())
	}
	if err != nil {
		return err
	}
	c, err := smtp.NewClient(conn, "localhost")
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if !implicit {
		if err := c.StartTLS(tlsConf); err != nil {
			return err
		}
	}
	if auth != nil {
		if err := c.Auth(auth); err != nil {
			return err
		}
	}
	if err := c.Mail("from@example.com"); err != nil {
		return err
	}
	if err := c.Rcpt("to@example.com"); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte("Subject: hi\r\n\r\nbody\r\n.leading dot\r\n")); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

func TestServerStartTLS(t *testing.T) {
	s := smtptest.New(t, smtptest.Options{TLS: smtptest.StartTLS, Auth: true})
	if err := send(t, s, false, smtp.PlainAuth("", "user", "pass", "localhost")); err != nil {
		t.Fatal(err)
	}
	msgs := s.Messages()
	if len(msgs) != 1 {
		t.Fatalf("%d messages, want 1", len(msgs))
	}
	m := msgs[0]
	if m.From != "from@example.com" || len(m.To) != 1 || m.To[0] != "to@example.com" || !m.TLS ||
		m.User != "user" || m.Password != "pass" {
		t.Errorf("message %+v", m)
	}
	if !strings.Contains(string(m.Data), "body\r\n.leading dot\r\n") {
		t.Errorf("data %q: want the dot unstuffed", m.Data)
	}
}

func TestServerImplicitTLS(t *testing.T) {
	s := smtptest.New(t, smtptest.Options{TLS: smtptest.Implicit})
	if err := send(t, s, true, nil); err != nil {
		t.Fatal(err)
	}
	if n := len(s.Messages()); n != 1 || !s.Messages()[0].TLS {
		t.Fatalf("%d messages, want 1 over TLS", n)
	}
}

func TestServerNoStartTLS(t *testing.T) {
	s := smtptest.New(t, smtptest.Options{TLS: smtptest.None})
	err := send(t, s, false, nil)
	if err == nil {
		t.Fatal("STARTTLS succeeded on a server without it")
	}
	if got := s.Commands(); strings.Contains(strings.Join(got, " "), "MAIL") {
		t.Errorf("commands %v: no MAIL expected", got)
	}
}

func TestServerScriptedReply(t *testing.T) {
	s := smtptest.New(t, smtptest.Options{TLS: smtptest.StartTLS, Reply: func(cmd string) (int, string) {
		if strings.HasPrefix(cmd, "RCPT") {
			return 550, "no such user"
		}
		return 0, ""
	}})
	err := send(t, s, false, nil)
	if err == nil || !strings.Contains(err.Error(), "550") {
		t.Fatalf("send: %v, want 550", err)
	}
	if len(s.Messages()) != 0 {
		t.Error("a message was kept after a refused RCPT")
	}
}

func TestServerAuthRequiresTLS(t *testing.T) {
	s := smtptest.New(t, smtptest.Options{TLS: smtptest.None, Auth: true})
	conn, err := net.Dial("tcp", s.Addr())
	if err != nil {
		t.Fatal(err)
	}
	c, err := smtp.NewClient(conn, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if ok, _ := c.Extension("AUTH"); ok {
		t.Error("AUTH offered without TLS")
	}
}

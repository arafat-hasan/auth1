package smtptest

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TLSMode is how the server offers TLS.
type TLSMode int

// The TLS modes.
const (
	// StartTLS offers STARTTLS on a plain connection.
	StartTLS TLSMode = iota
	// Implicit speaks TLS from the first byte, as port 465 does.
	Implicit
	// None offers no TLS at all.
	None
)

// Options configure a server.
type Options struct {
	TLS TLSMode
	// Auth offers AUTH PLAIN, only once the connection is over TLS.
	Auth bool
	// Reply, when set, is asked first for every command line (verb and arguments as sent; an AUTH
	// line as "AUTH PLAIN" only) and for "END-DATA" once a message's data is read. A code above 0
	// is answered instead of the server's own reply, and the command has no effect.
	Reply func(cmd string) (code int, text string)
}

// Message is a message the server accepted.
type Message struct {
	From     string
	To       []string
	Data     []byte // as sent, CRLF line ends, dots unstuffed
	TLS      bool
	User     string
	Password string
}

// Server is an in-process SMTP server on 127.0.0.1.
type Server struct {
	o       Options
	ln      net.Listener
	tlsConf *tls.Config
	roots   *x509.CertPool
	done    chan struct{}
	hanging atomic.Bool
	wg      sync.WaitGroup

	mu    sync.Mutex
	conns map[net.Conn]bool
	msgs  []Message
	cmds  []string
}

// New starts a server, stopped when the test ends.
func New(t testing.TB, o Options) *Server {
	t.Helper()
	cert, roots := certificate(t)
	s := &Server{o: o, roots: roots, done: make(chan struct{}), conns: map[net.Conn]bool{},
		tlsConf: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if o.TLS == Implicit {
		ln = tls.NewListener(ln, s.tlsConf)
	}
	s.ln = ln
	s.wg.Add(1)
	go s.accept()
	t.Cleanup(s.close)
	return s
}

// Addr is the server's host:port.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// RootCAs holds the CA of the server's certificate, which names localhost and 127.0.0.1.
func (s *Server) RootCAs() *x509.CertPool { return s.roots }

// Messages returns the messages accepted so far.
func (s *Server) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Message(nil), s.msgs...)
}

// Commands returns every command line received so far, an AUTH line as "AUTH PLAIN".
func (s *Server) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.cmds...)
}

// Hang makes the server stop answering: a new connection gets no greeting, and an open one no
// further reply, until the test ends.
func (s *Server) Hang() { s.hanging.Store(true) }

func (s *Server) close() {
	close(s.done)
	_ = s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *Server) accept() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[c] = true
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() {
				_ = c.Close()
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
			}()
			s.serve(c)
		}()
	}
}

// session is one connection's state.
type session struct {
	conn       net.Conn
	r          *bufio.Reader
	w          *textproto.Writer
	tls        bool
	user, pass string
	from       string
	to         []string
}

func (ss *session) reply(code int, text string) { _ = ss.w.PrintfLine("%d %s", code, text) }

func (ss *session) reset(c net.Conn) {
	ss.conn = c
	ss.r = bufio.NewReader(c)
	ss.w = textproto.NewWriter(bufio.NewWriter(c))
}

// wait blocks a hanging server's connection until the test ends, and reports whether it did.
func (s *Server) wait() bool {
	if !s.hanging.Load() {
		return false
	}
	<-s.done
	return true
}

func (s *Server) serve(c net.Conn) {
	ss := &session{tls: s.o.TLS == Implicit}
	ss.reset(c)
	if s.wait() {
		return
	}
	ss.reply(220, "localhost ESMTP smtptest")
	for {
		line, err := ss.r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if s.wait() {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		logged := line
		if verb == "AUTH" {
			logged = "AUTH PLAIN"
		}
		s.mu.Lock()
		s.cmds = append(s.cmds, logged)
		s.mu.Unlock()
		if s.o.Reply != nil {
			if code, text := s.o.Reply(logged); code > 0 {
				ss.reply(code, text)
				continue
			}
		}
		switch verb {
		case "EHLO", "HELO":
			s.ehlo(ss)
		case "STARTTLS":
			if s.o.TLS != StartTLS || ss.tls {
				ss.reply(502, "not supported")
				continue
			}
			ss.reply(220, "ready to start TLS")
			tc := tls.Server(ss.conn, s.tlsConf)
			if err := tc.Handshake(); err != nil {
				return
			}
			ss.reset(tc)
			ss.tls, ss.from, ss.to = true, "", nil
		case "AUTH":
			s.auth(ss, arg)
		case "MAIL":
			ss.from, ss.to = address(arg), nil
			ss.reply(250, "ok")
		case "RCPT":
			if ss.from == "" {
				ss.reply(503, "need MAIL first")
				continue
			}
			ss.to = append(ss.to, address(arg))
			ss.reply(250, "ok")
		case "DATA":
			if !s.data(ss) {
				return
			}
		case "RSET":
			ss.from, ss.to = "", nil
			ss.reply(250, "ok")
		case "NOOP":
			ss.reply(250, "ok")
		case "QUIT":
			ss.reply(221, "bye")
			return
		default:
			ss.reply(500, "unknown command")
		}
	}
}

// ehlo lists the extensions: STARTTLS before TLS, AUTH PLAIN after it.
func (s *Server) ehlo(ss *session) {
	lines := []string{"localhost"}
	if s.o.TLS == StartTLS && !ss.tls {
		lines = append(lines, "STARTTLS")
	}
	if s.o.Auth && ss.tls {
		lines = append(lines, "AUTH PLAIN")
	}
	for i, l := range lines {
		sep := "-"
		if i == len(lines)-1 {
			sep = " "
		}
		_ = ss.w.PrintfLine("250%s%s", sep, l)
	}
}

// auth answers AUTH PLAIN, with the initial response on the line or after a 334.
func (s *Server) auth(ss *session, arg string) {
	mech, initial, _ := strings.Cut(arg, " ")
	if !s.o.Auth || !ss.tls || !strings.EqualFold(mech, "PLAIN") {
		ss.reply(504, "unrecognised authentication")
		return
	}
	if initial == "" {
		ss.reply(334, "")
		l, err := ss.r.ReadString('\n')
		if err != nil {
			return
		}
		initial = strings.TrimRight(l, "\r\n")
	}
	raw, err := base64.StdEncoding.DecodeString(initial)
	parts := strings.Split(string(raw), "\x00")
	if err != nil || len(parts) != 3 {
		ss.reply(501, "malformed")
		return
	}
	ss.user, ss.pass = parts[1], parts[2]
	ss.reply(235, "authenticated")
}

// data reads a message to the lone dot and keeps it; false when the connection broke.
func (s *Server) data(ss *session) bool {
	if ss.from == "" || len(ss.to) == 0 {
		ss.reply(503, "need MAIL and RCPT first")
		return true
	}
	ss.reply(354, "end with .")
	var b bytes.Buffer
	for {
		l, err := ss.r.ReadString('\n')
		if err != nil {
			return false
		}
		if l == ".\r\n" || l == ".\n" {
			break
		}
		b.WriteString(strings.TrimPrefix(l, "."))
	}
	if s.o.Reply != nil {
		if code, text := s.o.Reply("END-DATA"); code > 0 {
			ss.reply(code, text)
			return true
		}
	}
	s.mu.Lock()
	s.msgs = append(s.msgs, Message{From: ss.from, To: ss.to, Data: b.Bytes(), TLS: ss.tls, User: ss.user, Password: ss.pass})
	s.mu.Unlock()
	ss.from, ss.to = "", nil
	ss.reply(250, "queued")
	return true
}

// address takes the address from "FROM:<a@b>" or "TO:<a@b> PARAMS".
func address(arg string) string {
	_, rest, _ := strings.Cut(arg, "<")
	a, _, _ := strings.Cut(rest, ">")
	return a
}

// certificate makes a CA and a certificate it signs for localhost and 127.0.0.1.
func certificate(t testing.TB) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "smtptest CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

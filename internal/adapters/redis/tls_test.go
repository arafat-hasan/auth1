package redis_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"

	"github.com/arafat-hasan/auth1/internal/adapters/redis"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/testing/redistest"
)

// tlsFront ends TLS in front of the Redis at addr, with a certificate for 127.0.0.1, and returns its
// port and the authority of the certificate.
func tlsFront(t *testing.T, addr string) (port string, roots *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(nil) // for its certificate
	defer srv.Close()
	roots = x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: srv.TLS.Certificates, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = in.Close() }()
				out, err := net.Dial("tcp", addr)
				if err != nil {
					return
				}
				defer func() { _ = out.Close() }()
				go func() { _, _ = io.Copy(out, in) }()
				_, _ = io.Copy(in, out)
			}()
		}
	}()
	_, port, err = net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port, roots
}

// patience bounds a call that is expected to end by itself.
const patience = 30 * time.Second

// TestTLS: outside development auth1 speaks TLS to Redis and verifies the certificate and the host's name,
// unless redis.tls says that a mesh encrypts the connection.
func TestTLS(t *testing.T) {
	t.Parallel()
	plain := redistest.Addr(t)
	port, roots := tlsFront(t, plain)
	for _, tc := range []struct {
		name string
		addr string
		tls  config.LinkTLS
		env  config.Environment
		// trusted adds the certificate's authority to the roots.
		trusted bool
		want    string // a pattern of the error; "" for an answer
		silent  bool   // the server never answers the handshake, so the timeout of Open ends it
	}{
		{"verified", "127.0.0.1:" + port, "", config.EnvProduction, true, "", false},
		{"verified, asked for in development", "127.0.0.1:" + port, config.TLSVerify, config.EnvDevelopment, true, "", false},
		{"unknown authority", "127.0.0.1:" + port, "", config.EnvProduction, false, "certificate", false},
		{"another host's certificate", "localhost:" + port, "", config.EnvProduction, true, "certificate", false},
		// Redis waits for the rest of what it takes for a command.
		{"a server without TLS", plain, "", config.EnvStaging, true, "deadline|timeout", true},
		{"plain over a mesh", plain, config.TLSMesh, config.EnvProduction, false, "", false},
		{"plain in development", plain, "", config.EnvDevelopment, false, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c, err := redis.Open(config.Redis{Address: tc.addr, TLS: tc.tls}, tc.env)
			if err != nil {
				t.Fatal(err)
			}
			o := *c.Options()
			_ = c.Close()
			if tc.trusted {
				o.TLSConfig.RootCAs = roots
			}
			if !tc.silent {
				// Room for a handshake on a loaded machine: the limiter's 100 ms are not what is tested.
				o.Dialer, o.DialTimeout, o.ReadTimeout, o.WriteTimeout, o.PoolTimeout = nil, patience, patience, patience, patience
			}
			c = goredis.NewClient(&o)
			defer func() { _ = c.Close() }()
			err = redis.Ping(c, patience)(context.Background())
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !regexp.MustCompile(tc.want).MatchString(err.Error())) {
				t.Errorf("ping = %v, want %q", err, tc.want)
			}
		})
	}
}

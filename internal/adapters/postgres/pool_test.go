package postgres_test

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/uptrace/bun"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
)

// dsnFile writes dsn to a file in a temporary directory and returns its path.
func dsnFile(t *testing.T, dsn string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(path, []byte(dsn), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// caFile writes a certificate to a file and returns its path, for a DSN's sslrootcert.
func caFile(t *testing.T) string {
	t.Helper()
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func dbConfig(path string) config.Database {
	return config.Database{DSNFile: config.NewSecretFile(path), MaxConns: 7, AcquireTimeout: 2 * time.Second}
}

const tlsRefusal = "sslmode must be verify-full or verify-ca outside development"

func TestOpenRefuses(t *testing.T) {
	t.Setenv("PGSSLMODE", "")

	missing := filepath.Join(t.TempDir(), "absent")
	for _, tc := range []struct {
		name     string
		path     string // when empty, a file holding dsn
		dsn      string
		env      config.Environment
		contains []string
		excludes []string
	}{
		{name: "missing file", path: missing, contains: []string{missing}},
		{name: "empty file", dsn: "", contains: []string{"is empty"}},
		{name: "blank file", dsn: " \n\t\n", contains: []string{"is empty"}},
		{
			name:     "malformed",
			dsn:      "postgres://u:hunter2@db.internal:notaport/x?sslmode=require",
			contains: []string{"invalid DSN"},
			excludes: []string{"hunter2", "db.internal"},
		},
		{name: "sslmode disable", dsn: "postgres://u@h/x?sslmode=disable", contains: []string{tlsRefusal}},
		{name: "sslmode allow", dsn: "postgres://u@h/x?sslmode=allow", contains: []string{tlsRefusal}},
		{name: "sslmode prefer", dsn: "postgres://u@h/x?sslmode=prefer", contains: []string{tlsRefusal}},
		{name: "sslmode require", dsn: "postgres://u@h/x?sslmode=require", contains: []string{tlsRefusal}},
		{name: "sslmode require, two hosts", dsn: "postgres://u@h,i/x?sslmode=require", contains: []string{tlsRefusal}},
		{name: "no sslmode", dsn: "postgres://u@h/x", contains: []string{tlsRefusal}},
		{name: "keyword form, disable", dsn: "host=h user=u password=hunter2 sslmode=disable", contains: []string{tlsRefusal}, excludes: []string{"hunter2"}},
		{name: "staging, disable", dsn: "postgres://u@h/x?sslmode=disable", env: config.EnvStaging, contains: []string{tlsRefusal}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.path
			if path == "" {
				path = dsnFile(t, tc.dsn)
			}
			env := tc.env
			if env == "" {
				env = config.EnvProduction
			}
			db, err := postgres.Open(dbConfig(path), env)
			if err == nil {
				_ = db.Close()
				t.Fatal("Open succeeded; want an error")
			}
			msg := err.Error()
			for _, c := range append(tc.contains, path) {
				if !strings.Contains(msg, c) {
					t.Errorf("error %q does not contain %q", msg, c)
				}
			}
			for _, x := range tc.excludes {
				if strings.Contains(msg, x) {
					t.Errorf("error %q contains %q", msg, x)
				}
			}
			probe, err := postgres.OpenProbe(dbConfig(path), env)
			if err == nil {
				_ = probe.Close()
				t.Fatal("OpenProbe succeeded; want an error")
			}
			if err.Error() != msg {
				t.Errorf("OpenProbe error %q; want Open's %q", err, msg)
			}
		})
	}
}

func TestOpenRefusesSSLModeFromEnvironment(t *testing.T) {
	t.Setenv("PGSSLMODE", "prefer")
	db, err := postgres.Open(dbConfig(dsnFile(t, "postgres://u@h/x")), config.EnvProduction)
	if err == nil {
		_ = db.Close()
		t.Fatal("Open succeeded; want the TLS refusal")
	}
	if !strings.Contains(err.Error(), tlsRefusal) {
		t.Errorf("error %q; want the TLS refusal", err)
	}
}

func TestOpenAccepts(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	for _, tc := range []struct {
		name string
		dsn  string
		env  config.Environment
	}{
		{"require with a CA", "postgres://u@h/x?sslmode=require&sslrootcert=" + url.QueryEscape(caFile(t)), config.EnvProduction},
		{"development, require", "postgres://u@h/x?sslmode=require", config.EnvDevelopment},
		{"verify-full", "postgres://u@h/x?sslmode=verify-full", config.EnvProduction},
		{"keyword form, verify-ca", "host=h user=u sslmode=verify-ca", config.EnvTest},
		{"development, disable", "postgres://u@h/x?sslmode=disable", config.EnvDevelopment},
		{"development, no sslmode", "postgres://u@h/x", config.EnvDevelopment},
		{"trailing newline", "postgres://u@h/x?sslmode=verify-full\n", config.EnvProduction},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := postgres.Open(dbConfig(dsnFile(t, tc.dsn)), tc.env)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			_ = db.Close()
		})
	}
}

// hold takes n connections of db until the test ends or release is called.
func hold(t *testing.T, db *bun.DB, n int) (release func()) {
	t.Helper()
	conns := make([]bun.Conn, 0, n)
	release = sync.OnceFunc(func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
	t.Cleanup(release)
	for i := range n {
		c, err := db.Conn(t.Context())
		if err != nil {
			t.Fatalf("connection %d of %d: %v", i+1, n, err)
		}
		conns = append(conns, c)
	}
	return release
}

// TestOpenPoolExhausted is R-5: with every connection of the pool in use, a statement, a
// transaction and a connection alike wait no longer than the acquire timeout, then fail with
// UNAVAILABLE and a retry time; when the caller's context ends first, they fail with its error. They
// work again once a connection is free.
func TestOpenPoolExhausted(t *testing.T) {
	t.Parallel()
	cfg := dbConfig(dsnFile(t, pgtest.Empty(t)))
	cfg.MaxConns, cfg.AcquireTimeout = 2, 200*time.Millisecond
	db, err := postgres.Open(cfg, config.EnvDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	release := hold(t, db, 2)
	uow := postgres.NewUnitOfWork(db, cfg.AcquireTimeout, noop.NewTracerProvider())
	uses := map[string]func(context.Context) error{
		"statement": func(ctx context.Context) error { _, err := db.ExecContext(ctx, "SELECT 1"); return err },
		"query":     func(ctx context.Context) error { var n int; return db.NewRaw("SELECT 1").Scan(ctx, &n) },
		"unit of work": func(ctx context.Context) error {
			return uow.Do(ctx, func(context.Context) error { return nil })
		},
	}
	for name, use := range uses {
		// The outer deadline keeps a wait without a bound from hanging the test.
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		start := time.Now()
		err := use(ctx)
		cancel()
		var de *domain.Error
		if !errors.As(err, &de) || de.Code != domain.CodeUnavailable || de.RetryAfter != time.Second {
			t.Errorf("%s with the pool exhausted: %v; want UNAVAILABLE, retry after 1s", name, err)
		}
		if d := time.Since(start); d < 150*time.Millisecond || d > 2*time.Second {
			t.Errorf("%s failed after %v; want the acquire timeout", name, d)
		}
		ctx, cancel = context.WithTimeout(t.Context(), 20*time.Millisecond)
		if err := use(ctx); !errors.Is(err, context.DeadlineExceeded) || errors.As(err, new(*domain.Error)) {
			t.Errorf("%s whose caller gave up: %v; want its context's error alone", name, err)
		}
		cancel()
	}
	release()
	for name, use := range uses {
		if err := use(t.Context()); err != nil {
			t.Errorf("%s with the pool free again: %v", name, err)
		}
	}
}

// TestOpenRecordsWait: every wait for a connection of the pool is recorded, of a statement and of a
// transaction, and also the one that timed out, whose length says why the request failed. One that the
// caller gave up is not.
func TestOpenRecordsWait(t *testing.T) {
	t.Parallel()
	reader := sdkmetric.NewManualReader()
	waits, err := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test").Float64Histogram("auth1_db_pool_wait_seconds")
	if err != nil {
		t.Fatal(err)
	}
	// recorded returns how many waits there were since the start, and their sum in seconds.
	recorded := func() (n uint64, seconds float64) {
		t.Helper()
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(t.Context(), &rm); err != nil {
			t.Fatal(err)
		}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				for _, dp := range m.Data.(metricdata.Histogram[float64]).DataPoints {
					if dp.Attributes.Len() != 0 {
						t.Errorf("a wait has the labels %v; want none", dp.Attributes)
					}
					n, seconds = n+dp.Count, seconds+dp.Sum
				}
			}
		}
		return n, seconds
	}
	cfg := dbConfig(dsnFile(t, pgtest.Empty(t)))
	cfg.MaxConns, cfg.AcquireTimeout = 1, 10*time.Second
	db, err := postgres.Open(cfg, config.EnvDevelopment, postgres.WithWait(waits))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	const held = 300 * time.Millisecond
	release := hold(t, db, 1)
	if n, _ := recorded(); n != 1 {
		t.Fatalf("%d waits after the first connection, want 1", n)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if _, err := db.ExecContext(ctx, "SELECT 1"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a caller that gave up: %v", err)
	}
	n, before := recorded()
	if n != 1 {
		t.Errorf("%d waits after a caller gave up, want still 1", n)
	}
	time.AfterFunc(held, release)
	uow := postgres.NewUnitOfWork(db, cfg.AcquireTimeout, noop.NewTracerProvider())
	if err := uow.Do(t.Context(), func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	n, after := recorded()
	if n != 2 || after-before < held.Seconds()/2 {
		t.Errorf("%d waits, the last of %.3f s; want 2, about %v", n, after-before, held)
	}

	cfg.AcquireTimeout = 200 * time.Millisecond
	short, err := postgres.Open(cfg, config.EnvDevelopment, postgres.WithWait(waits))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = short.Close() })
	hold(t, short, 1)
	n, before = recorded()
	if _, err := short.ExecContext(t.Context(), "SELECT 1"); !errors.Is(err, app.ErrStoreUnavailable) {
		t.Fatalf("with the pool exhausted: %v; want ErrStoreUnavailable", err)
	}
	if m, after := recorded(); m != n+1 || after-before < 0.15 {
		t.Errorf("%d waits more, %.3f s; want the one that timed out after 0.2 s", m-n, after-before)
	}
}

// TestOpenDialBounded: an attempt to connect to a host that accepts and never answers ends within
// seconds and frees its place in the pool, so that the pool works again once the host does. The
// second attempt, with a pool of one, shows that the first has ended.
func TestOpenDialBounded(t *testing.T) {
	t.Parallel()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	dialled := make(chan struct{}, 100)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
			dialled <- struct{}{}
		}
	}()
	cfg := dbConfig(dsnFile(t, "postgres://u@"+l.Addr().String()+"/x?sslmode=disable"))
	cfg.MaxConns, cfg.AcquireTimeout = 1, 100*time.Millisecond
	db, err := postgres.Open(cfg, config.EnvDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	deadline := time.Now().Add(15 * time.Second)
	for n := 0; n < 2; {
		if _, err := db.ExecContext(t.Context(), "SELECT 1"); !errors.Is(err, app.ErrStoreUnavailable) {
			t.Fatalf("a silent host: %v; want ErrStoreUnavailable", err)
		}
		select {
		case <-dialled:
			n++
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d attempts to connect in 15s; want the first to have ended", n)
		}
	}
}

// TestOpenCloseReleases: closing the pool ends its connections on the server.
func TestOpenCloseReleases(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Empty(t)
	db, err := postgres.Open(dbConfig(dsnFile(t, dsn)), config.EnvDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	hold(t, db, 3)()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	other, err := postgres.OpenProbe(dbConfig(dsnFile(t, dsn)), config.EnvDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	left := -1
	for range 50 { // a backend leaves pg_stat_activity just after its client has gone
		if err := other.QueryRowContext(t.Context(), `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND pid <> pg_backend_pid()`).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if left == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("%d connections left after Close", left)
}

func TestPing(t *testing.T) {
	t.Run("reachable", func(t *testing.T) {
		probe, err := postgres.OpenProbe(dbConfig(dsnFile(t, pgtest.Empty(t))), config.EnvDevelopment)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = probe.Close() }()
		if err := postgres.Ping(probe, time.Second)(context.Background()); err != nil {
			t.Errorf("Ping: %v", err)
		}
	})
	t.Run("request pool busy", func(t *testing.T) {
		cfg := dbConfig(dsnFile(t, pgtest.Empty(t)))
		cfg.MaxConns = 1
		db, err := postgres.Open(cfg, config.EnvDevelopment)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		conn, err := db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()

		probe, err := postgres.OpenProbe(cfg, config.EnvDevelopment)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = probe.Close() }()
		if got := probe.Stats().MaxOpenConnections; got != 1 {
			t.Errorf("probe MaxOpenConnections = %d, want 1", got)
		}
		if err := postgres.Ping(probe, time.Second)(context.Background()); err != nil {
			t.Errorf("Ping with every request connection busy: %v", err)
		}
	})
	t.Run("unreachable", func(t *testing.T) {
		probe, err := postgres.OpenProbe(dbConfig(dsnFile(t, "postgres://u:hunter2@127.0.0.1:1/x?sslmode=disable")), config.EnvDevelopment)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = probe.Close() }()
		start := time.Now()
		err = postgres.Ping(probe, 200*time.Millisecond)(context.Background())
		if err == nil {
			t.Fatal("Ping succeeded; want an error")
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("Ping took %v; want about its 200ms timeout", d)
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("error %q contains the password", err)
		}
	})
}

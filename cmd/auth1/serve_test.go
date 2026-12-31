package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // the pgx driver for database/sql

	deploypg "github.com/arafat-hasan/auth1/deploy/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres/migrate"
	"github.com/arafat-hasan/auth1/internal/http/server"
	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
	"github.com/arafat-hasan/auth1/internal/testing/redistest"
	"github.com/arafat-hasan/auth1/migrations"
)

// testDeps binds every listener on 127.0.0.1:0 and reports each bound address on addrs, keyed by
// the configured address.
func testDeps(addrs chan<- [2]string) serveDeps {
	return serveDeps{
		listen: func(network, addr string) (net.Listener, error) {
			ln, err := net.Listen(network, "127.0.0.1:0")
			if err == nil {
				addrs <- [2]string{addr, ln.Addr().String()}
			}
			return ln, err
		},
		drainDelay: 300 * time.Millisecond,
		// Above the 5 s for which http.Server.Shutdown takes a connection that sent no request for a
		// busy one: the client may have dialled one it did not need.
		shutdownTimeout:  10 * time.Second,
		telemetryTimeout: 5 * time.Second,
	}
}

// waitDraining polls url until it answers 503, since the drain begins on the server's goroutine
// shortly after the context is cancelled.
func waitDraining(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(200 * time.Millisecond) // within testDeps' drain delay
	for {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", url, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusServiceUnavailable {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET %s: still %d after the drain began", url, resp.StatusCode)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestStopFitsGracePeriod(t *testing.T) {
	t.Parallel()

	// Kubernetes' default terminationGracePeriodSeconds; SIGKILL follows it.
	const grace = 30 * time.Second
	if total := drainDelay + shutdownTimeout + telemetryTimeout; total >= grace {
		t.Errorf("stop sequence takes up to %v, want under %v", total, grace)
	}
	if shutdownTimeout < server.WriteTimeout {
		t.Errorf("shutdownTimeout %v is shorter than the write timeout %v", shutdownTimeout, server.WriteTimeout)
	}
}

func newTestServeCmd(deps serveDeps, out io.Writer, environ []string, args ...string) func(ctx context.Context) error {
	cmd := newServeCmd(func() []string { return environ }, buildInfo{Version: "v-test"}, deps)
	cmd.SetOut(out)
	cmd.SetErr(out)
	cmd.SetArgs(args)
	return cmd.ExecuteContext
}

func TestServeRefusesInvalidConfig(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "broken.yaml")
	if err := os.WriteFile(path, []byte("tokens:\n  access_ttl: 1h\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var bound atomic.Bool
	deps := serveDeps{listen: func(string, string) (net.Listener, error) {
		bound.Store(true)
		return nil, errors.New("must not bind")
	}}
	var out bytes.Buffer
	err := newTestServeCmd(deps, &out, nil, "--config", path)(context.Background())
	if !errors.Is(err, errConfigInvalid) {
		t.Fatalf("serve = %v, want errConfigInvalid\n%s", err, out.String())
	}
	for _, p := range []string{"tokens.access_ttl", "http.issuer", "clients"} {
		if !strings.Contains(out.String(), "  - "+p+": ") {
			t.Errorf("output does not name %s:\n%s", p, out.String())
		}
	}
	if bound.Load() {
		t.Error("serve bound a listener with an invalid configuration")
	}
}

// TestServeRefusesBadDenyList: serve parses passwords.deny_list_file before binding anything.
func TestServeRefusesBadDenyList(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	restoreDefaults(t)
	deny := filepath.Join(t.TempDir(), "deny.txt")
	writeFile(t, deny, "password\nsecret\xff\n")
	var bound atomic.Bool
	deps := serveDeps{listen: func(string, string) (net.Listener, error) {
		bound.Store(true)
		return nil, errors.New("must not bind")
	}, telemetryTimeout: time.Second}
	var out bytes.Buffer
	environ := append(slices.Clone(developmentEnv), "AUTH1_PASSWORDS_DENY_LIST_FILE="+deny)
	err := newTestServeCmd(deps, &out, environ, "--config", "config.example.yaml")(context.Background())
	if !errors.Is(err, errConfigInvalid) {
		t.Fatalf("serve = %v, want errConfigInvalid\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "  - passwords.deny_list_file: line 2: not UTF-8\n") {
		t.Errorf("output does not name the deny-list problem:\n%s", out.String())
	}
	if bound.Load() {
		t.Error("serve bound a listener with a bad deny-list")
	}
}

func TestServeRequiresConfig(t *testing.T) {
	t.Parallel()

	err := newTestServeCmd(serveDeps{}, &bytes.Buffer{}, nil)(context.Background())
	if err == nil {
		t.Fatal("serve without --config: want an error")
	}
}

// TestServeBindFailure runs from the repository root, where the example's secret paths resolve.
func TestServeBindFailure(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	restoreDefaults(t)

	tests := []struct{ failAddr, wantKey string }{
		{":8080", `http.listen ":8080"`},
		{":9090", `telemetry.metrics_listen ":9090"`},
	}
	for _, tt := range tests {
		var opened []net.Listener
		deps := serveDeps{
			listen: func(network, addr string) (net.Listener, error) {
				if addr == tt.failAddr {
					return nil, errors.New("address already in use")
				}
				ln, err := net.Listen(network, "127.0.0.1:0")
				opened = append(opened, ln)
				return ln, err
			},
			drainDelay: time.Millisecond, shutdownTimeout: time.Second, telemetryTimeout: time.Second,
		}
		err := newTestServeCmd(deps, &bytes.Buffer{}, serveEnv, "--config", "config.example.yaml")(context.Background())
		if err == nil || !strings.Contains(err.Error(), tt.wantKey) || !strings.Contains(err.Error(), "address already in use") {
			t.Errorf("fail %s: serve = %v, want the %s bind error", tt.failAddr, err, tt.wantKey)
		}
		for _, ln := range opened {
			_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond)) // an open listener must not block the test
			if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
				t.Errorf("fail %s: listener %s was left open", tt.failAddr, ln.Addr())
			}
		}
	}
}

func TestServeRuns(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	restoreDefaults(t)

	addrs := make(chan [2]string, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	env := append(dsnEnv(t, pgtest.DSN(t)), promoteAtOnce)
	run := newTestServeCmd(testDeps(addrs), &bytes.Buffer{}, env, "--config", "config.example.yaml")
	done := make(chan error, 1)
	go func() { done <- run(ctx) }()

	bound := map[string]string{}
	for range 2 {
		select {
		case a := <-addrs:
			bound[a[0]] = a[1]
		case err := <-done:
			t.Fatalf("serve returned early: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("serve did not bind its listeners")
		}
	}
	api, metrics := "http://"+bound[":8080"], "http://"+bound[":9090"]

	expect := func(url string, code int, contentType, contains string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", url, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != code {
			t.Errorf("GET %s: status %d, want %d: %s", url, resp.StatusCode, code, b)
		}
		if contentType != "" && resp.Header.Get("Content-Type") != contentType {
			t.Errorf("GET %s: Content-Type %q, want %q", url, resp.Header.Get("Content-Type"), contentType)
		}
		if !strings.Contains(string(b), contains) {
			t.Errorf("GET %s: body does not contain %q: %s", url, contains, b)
		}
		return string(b)
	}
	expect(api+"/livez", 200, "application/json", `"ok"`)
	readyz := expect(api+"/readyz", 200, "application/json", `"draining"`)
	if !strings.Contains(readyz, `"postgres"`) || !strings.Contains(readyz, `"keyring"`) || !strings.Contains(readyz, `"redis"`) {
		t.Errorf("/readyz lacks the postgres, keyring or redis check: %s", readyz)
	}
	expect(api+"/.well-known/jwks.json", 200, "application/json", `"kty":"RSA"`)
	expect(api+"/.well-known/oauth-authorization-server", 200, "application/json", `"jwks_uri":"https://id.example.com/.well-known/jwks.json"`)
	expect(api+"/nope", 404, "application/problem+json", `"NOT_FOUND"`)
	expect(metrics+"/metrics", 200, "", "http_server_request_duration_seconds_bucket")

	cancel()
	// Within the drain delay the API still answers, and /readyz fails once the drain has begun.
	waitDraining(t, api+"/readyz")
	body := expect(api+"/readyz", 503, "application/json", "")
	var ready struct {
		Checks []struct{ Name, Status string } `json:"checks"`
	}
	if err := json.Unmarshal([]byte(body), &ready); err != nil || len(ready.Checks) != 4 ||
		ready.Checks[0].Name != "draining" || ready.Checks[0].Status != "failing" {
		t.Errorf("/readyz while draining: %s", body)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Errorf("serve = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
}

// serveEnv is development with the capture adapter, so serve tests read the messages sent at
// /dev/messages; TestServeNotificationAdapter runs the notification adapter instead.
var serveEnv = append(slices.Clone(developmentEnv), "AUTH1_DELIVERY_ADAPTER=capture")

// promoteAtOnce lets the example's signing key sign as soon as it is published, so that serve can
// become ready on a fresh database.
const promoteAtOnce = "AUTH1_KEYS_MIN_PUBLISH_BEFORE_USE=0s"

// migrated runs the roles script and the migrations, as superuser, on the database at dsn.
func migrated(t *testing.T, dsn string) {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(t.Context(), deploypg.RolesSQL); err != nil {
		t.Fatalf("roles script: %v", err)
	}
	if _, err := migrate.New(db, migrations.FS).Up(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
}

// restoreDefaults puts back the default logger, which serve replaces.
func restoreDefaults(t *testing.T) {
	t.Helper()
	logger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(logger) })
}

// dsnEnv writes dsn to a file and returns the overrides that make serve use it in development.
func dsnEnv(t *testing.T, dsn string) []string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dsn")
	writeFile(t, path, dsn)
	return append(slices.Clone(serveEnv), "AUTH1_DATABASE_DSN_FILE="+path)
}

// startServe runs serve on the example configuration with environ, from the repository root, and
// returns the API's base URL; opts adjust testDeps. The test's cleanup stops serve and checks that it returned nil.
func startServe(t *testing.T, environ []string, opts ...func(*serveDeps)) string {
	t.Helper()
	api, _ := startServeWithMetrics(t, environ, opts...)
	return api
}

// startServeWithMetrics is startServe, also returning the metrics server's base URL.
func startServeWithMetrics(t *testing.T, environ []string, opts ...func(*serveDeps)) (api, metrics string) {
	t.Helper()
	return startServeConfig(t, "config.example.yaml", environ, opts...)
}

// startServeConfig is startServeWithMetrics on the configuration file config, relative to the
// repository root or absolute.
func startServeConfig(t *testing.T, config string, environ []string, opts ...func(*serveDeps)) (api, metrics string) {
	t.Helper()
	t.Chdir(filepath.Join("..", ".."))
	restoreDefaults(t)

	addrs := make(chan [2]string, 2)
	ctx, cancel := context.WithCancel(context.Background())
	deps := testDeps(addrs)
	for _, o := range opts {
		o(&deps)
	}
	run := newTestServeCmd(deps, &bytes.Buffer{}, environ, "--config", config)
	done := make(chan error, 1)
	go func() { done <- run(ctx) }()
	t.Cleanup(func() {
		http.DefaultClient.CloseIdleConnections() // so that serve need not wait for them
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("serve = %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("serve did not stop")
		}
	})

	bound := map[string]string{}
	for range 2 {
		select {
		case a := <-addrs:
			bound[a[0]] = a[1]
		case err := <-done:
			t.Fatalf("serve returned early: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("serve did not bind its listeners")
		}
	}
	return "http://" + bound[":8080"], "http://" + bound[":9090"]
}

// check returns the status of the named check in a /readyz body, or "" when it is absent.
func check(t *testing.T, body, name string) string {
	t.Helper()
	var ready struct {
		Checks []struct{ Name, Status string } `json:"checks"`
	}
	if err := json.Unmarshal([]byte(body), &ready); err != nil {
		t.Fatalf("/readyz body %q: %v", body, err)
	}
	for _, c := range ready.Checks {
		if c.Name == name {
			return c.Status
		}
	}
	return ""
}

func get(t *testing.T, url string) (int, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// waitReady polls /readyz until it answers code with the postgres check in state, or fails t
// after within.
func waitReady(t *testing.T, api string, code int, state string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		got, body := get(t, api+"/readyz")
		if got == code && check(t, body, "postgres") == state {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("/readyz = %d %s after %v; want %d with postgres %s", got, body, within, code, state)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestServeReadinessFollowsPostgres(t *testing.T) {
	srv := pgtest.NewServer(t)
	migrated(t, srv.DSN())
	api := startServe(t, append(dsnEnv(t, srv.DSN()), promoteAtOnce))

	waitReady(t, api, http.StatusOK, "ok", 5*time.Second)
	srv.Stop(t)
	waitReady(t, api, http.StatusServiceUnavailable, "failing", 3*time.Second)
	if code, _ := get(t, api+"/livez"); code != http.StatusOK {
		t.Errorf("/livez = %d while PostgreSQL is stopped; want 200", code)
	}
	srv.Start(t)
	waitReady(t, api, http.StatusOK, "ok", 10*time.Second)
}

func TestServeStartsWithPostgresDown(t *testing.T) {
	api := startServe(t, dsnEnv(t, "postgres://u@127.0.0.1:1/x?sslmode=disable"))
	waitReady(t, api, http.StatusServiceUnavailable, "failing", 3*time.Second)
	if code, _ := get(t, api+"/livez"); code != http.StatusOK {
		t.Errorf("/livez = %d; want 200", code)
	}
}

func TestServeRefusesEmptyDSN(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	restoreDefaults(t)
	var bound atomic.Bool
	deps := serveDeps{listen: func(string, string) (net.Listener, error) {
		bound.Store(true)
		return nil, errors.New("must not bind")
	}, telemetryTimeout: time.Second}
	err := newTestServeCmd(deps, &bytes.Buffer{}, dsnEnv(t, ""), "--config", "config.example.yaml")(context.Background())
	if err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Errorf("serve = %v; want the empty DSN error", err)
	}
	if bound.Load() {
		t.Error("serve bound a listener before refusing the DSN")
	}
}

// errorsTotal returns auth1_rate_limiter_errors_total from a /metrics body (its one series, with
// the exporter's scope labels), or 0 when absent.
func errorsTotal(t *testing.T, body string) float64 {
	t.Helper()
	for line := range strings.Lines(body) {
		rest, ok := strings.CutPrefix(line, "auth1_rate_limiter_errors_total")
		if !ok || (rest[0] != ' ' && rest[0] != '{') {
			continue
		}
		fields := strings.Fields(rest)
		var f float64
		if _, err := fmt.Sscan(fields[len(fields)-1], &f); err != nil {
			t.Fatalf("metric line %q: %v", line, err)
		}
		return f
	}
	return 0
}

// TestServeRateLimitsAndFailsOpen: L-1 answers 429 with Retry-After; with Redis stopped, requests
// pass, readiness holds and auth1_rate_limiter_errors_total increases (TDD-07 §8).
func TestServeRateLimitsAndFailsOpen(t *testing.T) {
	rds := redistest.NewServer(t)
	api, metrics := startServeWithMetrics(t, append(dsnEnv(t, pgtest.DSN(t)), promoteAtOnce,
		"AUTH1_REDIS_ADDRESS="+rds.Addr(), "AUTH1_RATE_LIMITS_GLOBAL_IP_LIMIT=2"))
	waitReady(t, api, http.StatusOK, "ok", 5*time.Second)

	jwks := api + "/.well-known/jwks.json"
	for i := range 2 {
		if code, body := get(t, jwks); code != http.StatusOK {
			t.Fatalf("request %d: %d %s, want 200", i+1, code, body)
		}
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, jwks, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" ||
		!strings.Contains(string(b), `"RATE_LIMITED"`) {
		t.Fatalf("third request: %d, Retry-After %q, %s; want 429 RATE_LIMITED with Retry-After",
			resp.StatusCode, resp.Header.Get("Retry-After"), b)
	}
	_, body := get(t, metrics+"/metrics")
	before := errorsTotal(t, body)

	rds.Stop(t)
	for i := range 3 {
		if code, body := get(t, jwks); code != http.StatusOK {
			t.Fatalf("with Redis stopped, request %d: %d %s, want 200", i+1, code, body)
		}
	}
	_, body = get(t, metrics+"/metrics")
	if after := errorsTotal(t, body); after < before+3 {
		t.Errorf("auth1_rate_limiter_errors_total went from %v to %v, want at least 3 more", before, after)
	}
	code, ready := get(t, api+"/readyz")
	if code != http.StatusOK || check(t, ready, "redis") != "failing" {
		t.Errorf("/readyz with Redis stopped = %d %s; want 200 with redis failing", code, ready)
	}
}

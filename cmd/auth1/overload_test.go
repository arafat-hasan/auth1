package main

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// reply is what a request of a concurrent burst got.
type reply struct {
	status int
	retry  string
	body   string
	took   time.Duration
}

// send posts body to url, or gets url when body is empty, with the bearer token when not empty. It
// may run on any goroutine.
func send(url, body, token string) (reply, error) {
	method := http.MethodGet
	if body != "" {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(context.Background(), method, url, strings.NewReader(body))
	if err != nil {
		return reply{}, err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return reply{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	return reply{status: resp.StatusCode, retry: resp.Header.Get("Retry-After"), body: string(raw), took: time.Since(start)}, err
}

// wantOverloaded checks that r is 503 UNAVAILABLE with Retry-After: 1, given within most.
func (r reply) wantOverloaded(t *testing.T, what string, most time.Duration) {
	t.Helper()
	if r.status != http.StatusServiceUnavailable || r.retry != "1" || !strings.Contains(r.body, `"UNAVAILABLE"`) {
		t.Errorf("%s: %d, Retry-After %q, %s; want 503 UNAVAILABLE, retry after 1", what, r.status, r.retry, r.body)
	}
	if r.took > most {
		t.Errorf("%s answered after %v; want at most %v", what, r.took, most)
	}
}

// peakHeap samples the heap in use until stop, which returns its highest value.
func peakHeap() (stop func() uint64) {
	var peak atomic.Uint64
	done, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		for {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			peak.Store(max(peak.Load(), m.HeapInuse))
			select {
			case <-done:
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
	return func() uint64 { close(done); <-ended; return peak.Load() }
}

func signInBody(email, password string) string {
	return fmt.Sprintf(`{"client_id":"web","identifier":{"type":"email","value":%q},"password":%q}`, email, password)
}

// TestT36HashingSaturated is acceptance test T-36, and R-5 for the Argon2id slots: with one hashing
// slot, a burst of sign-ins is hashed one at a time; the others wait no longer than queue_timeout and
// get 503 with Retry-After, and memory stays that of a few hashes, not of the burst. What needs no
// hash is served meanwhile.
func TestT36HashingSaturated(t *testing.T) {
	const (
		burst = 40
		hash  = 64 << 20 // passwords.argon2.memory of the example
	)
	s := startSignInServer(t, "AUTH1_PASSWORDS_ARGON2_MAX_CONCURRENT=1", "AUTH1_PASSWORDS_ARGON2_QUEUE_TIMEOUT=50ms",
		"AUTH1_DATABASE_MAX_CONNS=2")
	runtime.GC()
	stop := peakHeap()
	var (
		wg      sync.WaitGroup
		replies [burst]reply
		errs    [burst]error
	)
	for i := range burst {
		wg.Go(func() {
			replies[i], errs[i] = send(s.api+"/v1/sessions", signInBody(fmt.Sprintf("nobody%d@example.org", i), "x"), "")
		})
	}
	jwks, err := send(s.api+"/.well-known/jwks.json", "", "")
	if err != nil || jwks.status != http.StatusOK {
		t.Errorf("the key set during the burst: %d, %v; want 200", jwks.status, err)
	}
	wg.Wait()
	peak := stop()

	hashed, refused := 0, 0
	for i, r := range replies {
		switch {
		case errs[i] != nil:
			t.Errorf("request %d: %v", i, errs[i])
		case r.status == http.StatusUnauthorized:
			hashed++
		default:
			refused++
			r.wantOverloaded(t, fmt.Sprintf("request %d", i), 5*time.Second)
		}
	}
	if hashed == 0 || refused == 0 {
		t.Errorf("%d hashed, %d refused; want some of each", hashed, refused)
	}
	// Unbounded, the burst holds 40 hashes at once. The bound leaves room for those not yet collected.
	if peak > burst/4*hash {
		t.Errorf("the heap reached %d MiB; want at most %d", peak>>20, burst/4*hash>>20)
	}
	s.signIn(t, "web", "nobody@example.org", "x", "").want(t, http.StatusUnauthorized, "INVALID_CREDENTIALS")
}

// TestPoolExhausted is R-5 for the database, with a pool of 2: while two sign-ins hold both
// connections, waiting for an account another transaction has locked, a request that reads outside a
// transaction and one that opens one get 503 with Retry-After within acquire_timeout, though hashing
// slots are free. The two held finish once the lock is released.
func TestPoolExhausted(t *testing.T) {
	const email = "ada@example.org"
	s := startSignInServer(t, "AUTH1_DATABASE_MAX_CONNS=2", "AUTH1_DATABASE_ACQUIRE_TIMEOUT=500ms",
		"AUTH1_PASSWORDS_ARGON2_MAX_CONCURRENT=8")
	id := s.account(t, email)
	a := s.signIn(t, "web", email, regPassword, "")
	a.want(t, http.StatusOK, "")
	token := a.body["access_token"].(string)

	lock, err := s.db.BeginTx(t.Context(), &sql.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback() }()
	if _, err := lock.ExecContext(t.Context(), "SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE", id); err != nil {
		t.Fatal(err)
	}

	// The relays and jobs share the pool, so a sign-in may itself find it busy: each is tried until it
	// waits for the lock.
	var wg sync.WaitGroup
	var held [2]reply
	for i := range held {
		wg.Go(func() {
			for range 20 {
				r, err := send(s.api+"/v1/sessions", signInBody(email, regPassword), "")
				if held[i] = r; err != nil || r.status != http.StatusServiceUnavailable {
					return
				}
			}
		})
	}
	eventually(t, 10*time.Second, func() bool {
		return s.count(t, `SELECT count(*) FROM pg_stat_activity WHERE datname = current_database()
			AND wait_event_type = 'Lock'`) == 2
	})

	const most = 3 * time.Second // the timeout, and room for a slow machine
	for what, r := range map[string][2]string{
		"a read outside a transaction": {"/v1/me", ""},
		"a sign-in":                    {"/v1/sessions", signInBody("nobody@example.org", "x")},
		"a reset request":              {"/v1/password-resets", `{"client_id":"web","value":"nobody@example.org"}`},
	} {
		tok := ""
		if r[1] == "" {
			tok = token
		}
		got, err := send(s.api+r[0], r[1], tok)
		if err != nil {
			t.Fatal(err)
		}
		got.wantOverloaded(t, what, most)
	}

	if err := lock.Rollback(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	for _, r := range held {
		if r.status != http.StatusOK {
			t.Errorf("a sign-in that held a connection: %d %s; want 200", r.status, r.body)
		}
	}
	if r, err := send(s.api+"/v1/me", "", token); err != nil || r.status != http.StatusOK {
		t.Errorf("with the pool free again: %d, %v; want 200", r.status, err)
	}
}

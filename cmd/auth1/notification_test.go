package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

// notificationStub stands in for the notification service: it records each request and answers
// the status the test sets.
type notificationStub struct {
	srv    *httptest.Server
	status atomic.Int32
	mu     sync.Mutex
	got    []stubRequest
}

type stubRequest struct {
	key  string
	body []byte
}

func newNotificationStub(t *testing.T) *notificationStub {
	t.Helper()
	s := &notificationStub{}
	s.status.Store(http.StatusAccepted)
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.got = append(s.got, stubRequest{key: r.Header.Get("Idempotency-Key"), body: body})
		s.mu.Unlock()
		w.WriteHeader(int(s.status.Load()))
	}))
	t.Cleanup(s.srv.Close)
	return s
}

// requests returns the requests received so far whose Idempotency-Key is key.
func (s *notificationStub) requests(key string) []stubRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []stubRequest
	for _, r := range s.got {
		if r.key == key {
			out = append(out, r)
		}
	}
	return out
}

// deliveryRow is the part of a delivery outbox row the relay changes.
type deliveryRow struct {
	published, parked bool
	attempts          int
}

// nthDelivery waits for the (n+1)th delivery row, in id order, and returns its request id.
func nthDelivery(t *testing.T, db *sql.DB, n int) string {
	t.Helper()
	var id string
	eventually(t, 10*time.Second, func() bool {
		err := db.QueryRowContext(t.Context(), `
			SELECT body->>'request_id' FROM outbox WHERE destination = 'delivery'
			ORDER BY id OFFSET $1 LIMIT 1`, n).Scan(&id)
		return err == nil
	})
	return id
}

func deliveryState(t *testing.T, db *sql.DB, requestID string) deliveryRow {
	t.Helper()
	var r deliveryRow
	err := db.QueryRowContext(t.Context(), `
		SELECT published_at IS NOT NULL, parked_at IS NOT NULL, attempts FROM outbox
		WHERE destination = 'delivery' AND body->>'request_id' = $1`, requestID).Scan(&r.published, &r.parked, &r.attempts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// eventually polls cond until it holds, failing the test when it has not within the duration.
func eventually(t *testing.T, within time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("condition not met within %v", within)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// metricValue returns the value of the first sample in metrics whose line starts with prefix.
func metricValue(metrics, prefix string) string {
	for _, line := range strings.Split(metrics, "\n") {
		if strings.HasPrefix(line, prefix) {
			if i := strings.LastIndexByte(line, ' '); i >= 0 {
				return line[i+1:]
			}
		}
	}
	return ""
}

// TestServeNotificationAdapter runs serve with delivery.adapter notification against a stub
// notification service (TDD-06 §8.1): a registration's message is POSTed, references only, with
// its request id as Idempotency-Key; 202 publishes the row, 409 parks it (and the parked gauge
// shows it), and 503 retries it under the same key.
func TestServeNotificationAdapter(t *testing.T) {
	stub := newNotificationStub(t)
	s := startRegServer(t, "AUTH1_DELIVERY_ADAPTER=notification",
		"AUTH1_DELIVERY_NOTIFICATION_REQUEST_URL="+stub.srv.URL+"/v1/requests")
	contract := apitest.New(t)

	register := func(n int, email string) string {
		t.Helper()
		s.register(t, `{"email":"`+email+`"}`)
		return nthDelivery(t, s.db, n)
	}

	// 202: published, once, references only.
	accepted := register(0, "ada@example.org")
	eventually(t, 10*time.Second, func() bool { return deliveryState(t, s.db, accepted).published })
	got := stub.requests(accepted)
	if len(got) != 1 {
		t.Fatalf("%d requests with Idempotency-Key %s, want 1", len(got), accepted)
	}
	contract.CheckSchema(t, "DeliveryRequest", got[0].body)
	var body struct {
		RequestID string         `json:"request_id"`
		Recipient string         `json:"recipient"`
		Variables map[string]any `json:"variables"`
		Resolver  string         `json:"resolver"`
	}
	if err := json.Unmarshal(got[0].body, &body); err != nil {
		t.Fatal(err)
	}
	if body.RequestID != accepted || body.Resolver != "auth1" || !strings.HasPrefix(body.Recipient, "auth1:identifier:") {
		t.Errorf("body = %s, want request_id %s, resolver auth1 and an identifier reference", got[0].body, accepted)
	}
	for name, v := range body.Variables {
		if s, ok := v.(string); ok && !strings.HasPrefix(s, "auth1:") {
			t.Errorf("variable %s = %q, want a reference", name, s)
		}
	}
	if raw := string(got[0].body); strings.Contains(raw, "example.org") || strings.Contains(raw, "token=") {
		t.Errorf("body holds a resolved value: %s", raw)
	}

	// 409: parked after one attempt, and the parked gauge counts it.
	stub.status.Store(http.StatusConflict)
	conflict := register(1, "bea@example.org")
	eventually(t, 10*time.Second, func() bool { return deliveryState(t, s.db, conflict).parked })
	if st := deliveryState(t, s.db, conflict); st.published || st.attempts != 1 {
		t.Errorf("409 row = %+v, want parked after one attempt", st)
	}
	eventually(t, 20*time.Second, func() bool {
		_, metrics := get(t, s.metrics+"/metrics")
		return metricValue(metrics, `auth1_outbox_parked{destination="delivery"`) == "1"
	})

	// 503: retried with backoff under the same key and the same body, neither published nor parked.
	stub.status.Store(http.StatusServiceUnavailable)
	unavailable := register(2, "cy@example.org")
	eventually(t, 10*time.Second, func() bool { return len(stub.requests(unavailable)) >= 2 })
	if st := deliveryState(t, s.db, unavailable); st.published || st.parked || st.attempts < 2 {
		t.Errorf("503 row = %+v, want pending after at least two attempts", st)
	}
	sends := stub.requests(unavailable)
	for _, r := range sends[1:] {
		if !bytes.Equal(r.body, sends[0].body) {
			t.Errorf("a retry's body differs from the first send's:\n%s\n%s", r.body, sends[0].body)
		}
	}
}

// TestWarnResolverCallers: with the notification adapter, a configuration whose service callers
// hold no delivery:resolve, or whose service_auth.mode is unset, is warned of, since the service
// could resolve nothing; otherwise not.
func TestWarnResolverCallers(t *testing.T) {
	t.Parallel()
	resolve := config.Caller{Identity: "spiffe://cluster.local/ns/example/sa/notification", Scopes: []string{"delivery:resolve"}}
	other := config.Caller{Identity: "spiffe://cluster.local/ns/example/sa/reports", Scopes: []string{"tokens:introspect"}}
	for _, tc := range []struct {
		name    string
		adapter config.DeliveryAdapter
		mode    config.ServiceAuthMode
		callers []config.Caller
		warn    string
	}{
		{"notification without a resolver caller", config.DeliveryNotification, config.ServiceAuthMesh, []config.Caller{other}, "delivery:resolve"},
		{"notification without callers", config.DeliveryNotification, config.ServiceAuthBoth, nil, "delivery:resolve"},
		{"notification with a resolver caller", config.DeliveryNotification, config.ServiceAuthMesh, []config.Caller{other, resolve}, ""},
		{"notification with a resolver client", config.DeliveryNotification, config.ServiceAuthClientCredentials, []config.Caller{resolve}, ""},
		{"notification without a mode", config.DeliveryNotification, "", []config.Caller{resolve}, "service_auth.mode is unset"},
		{"direct without a resolver caller", config.DeliveryDirect, config.ServiceAuthMesh, []config.Caller{other}, ""},
		{"direct without a mode", config.DeliveryDirect, "", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := config.Default()
			cfg.Delivery.Adapter, cfg.ServiceAuth.Mode, cfg.ServiceAuth.Callers = tc.adapter, tc.mode, tc.callers
			var out bytes.Buffer
			warnResolverCallers(slog.New(slog.NewTextHandler(&out, nil)), &cfg)
			if tc.warn == "" {
				if out.Len() != 0 {
					t.Errorf("warned, want nothing:\n%s", out.String())
				}
			} else if !strings.Contains(out.String(), "level=WARN") || !strings.Contains(out.String(), tc.warn) {
				t.Errorf("logged %q, want a warning naming %q", out.String(), tc.warn)
			}
		})
	}
}

// TestConfigCheckNotification: config check refuses a notification URL that is not an absolute
// http or https URL, and prints, without failing, the warning for a missing resolver caller. It
// runs from the repository root.
func TestConfigCheckNotification(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	example, err := os.ReadFile("config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	write := func(t *testing.T, old, replacement string) string {
		t.Helper()
		s := strings.Replace(string(example), old, replacement, 1)
		if s == string(example) {
			t.Fatalf("the example has no %q; update the test", old)
		}
		path := filepath.Join(t.TempDir(), "notification.yaml")
		writeTestFile(t, path, s)
		return path
	}

	out, err := runConfigCheck(t, write(t, "request_url: http://notification/v1/requests", "request_url: notification/v1/requests"))
	if !errors.Is(err, errConfigInvalid) || !strings.Contains(out, "  - delivery.notification.request_url: ") {
		t.Errorf("config check = %v, want the URL refused\n%s", err, out)
	}

	out, err = runConfigCheck(t, write(t, "scopes: [delivery:resolve]", "scopes: [tokens:introspect]"))
	if err != nil || !strings.HasSuffix(out, "configuration OK\n") || !strings.Contains(out, "level=WARN") ||
		!strings.Contains(out, "delivery:resolve") {
		t.Errorf("config check = %v, want OK with the resolver-caller warning\n%s", err, out)
	}
	if strings.Contains(out, "time=") {
		t.Errorf("config check printed a log time:\n%s", out)
	}
}

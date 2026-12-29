package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

const (
	recipient = "auth1:identifier:0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7a8b"
	secret    = "auth1:secret:0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7a8c" //nolint:gosec // a reference, which names a secret and holds none
	identity  = "spiffe://cluster.local/ns/example/sa/notification"
)

// hook stands in for auth1's resolver hook: it answers status and, on 200, values.
type hook struct {
	mu     sync.Mutex
	status int
	values map[string]string
	calls  []resolveRequest
	xfcc   []string
}

func (h *hook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var req resolveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusUnprocessableEntity)
		return
	}
	h.calls = append(h.calls, req)
	h.xfcc = append(h.xfcc, r.Header.Get("X-Forwarded-Client-Cert"))
	w.WriteHeader(h.status)
	if h.status == http.StatusOK {
		_ = json.NewEncoder(w).Encode(map[string]any{"values": h.values})
	}
}

func start(t *testing.T, h *hook) string {
	t.Helper()
	auth1 := httptest.NewServer(h)
	t.Cleanup(auth1.Close)
	srv := httptest.NewServer(newService(auth1.URL, identity).routes())
	t.Cleanup(srv.Close)
	return srv.URL
}

func request(id, channel string) string {
	return `{"request_id":"` + id + `","type":"auth.email_verification_code","channel":"` + channel + `","locale":"en",` +
		`"recipient":"` + recipient + `","variables":{"code":"` + secret + `","expires_minutes":5,"note":"plain"},"resolver":"auth1"}`
}

func post(t *testing.T, base, body string) int {
	t.Helper()
	resp, err := http.Post(base+"/v1/requests", "application/json", strings.NewReader(body)) //nolint:gosec,noctx // a test server's URL
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode
}

// messages returns the answer's messages and its raw body.
func messages(t *testing.T, base, to string) ([]map[string]any, string) {
	t.Helper()
	resp, err := http.Get(base + "/messages?to=" + to) //nolint:gosec,noctx // a test server's URL
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Messages []map[string]any `json:"messages"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("body %s: %v", raw, err)
	}
	return out.Messages, string(raw)
}

func resolved() map[string]string {
	return map[string]string{recipient: "ada@example.org", secret: "123456"}
}

func TestResolvesAndKeeps(t *testing.T) {
	t.Parallel()
	h := &hook{status: http.StatusOK, values: resolved()}
	base := start(t, h)

	if got := post(t, base, request("c1:1", "email")); got != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", got)
	}
	if len(h.calls) != 1 {
		t.Fatalf("%d hook calls, want 1", len(h.calls))
	}
	call := h.calls[0]
	if call.RequestID != "c1:1" || call.Type != "auth.email_verification_code" ||
		!slices.Equal(call.References, []string{recipient, secret}) {
		t.Errorf("hook call = %+v, want the request's id, type and both references", call)
	}
	if h.xfcc[0] != "URI="+identity {
		t.Errorf("X-Forwarded-Client-Cert = %q, want the caller's identity", h.xfcc[0])
	}

	got, raw := messages(t, base, "ada@example.org")
	if len(got) != 1 {
		t.Fatalf("messages = %s, want one", raw)
	}
	vars, _ := got[0]["variables"].(map[string]any)
	if got[0]["to"] != "ada@example.org" || vars["code"] != "123456" || vars["expires_minutes"] != 5.0 || vars["note"] != "plain" {
		t.Errorf("message = %s, want the resolved address and code, and the plain variables", raw)
	}
	if other, raw := messages(t, base, "bea@example.org"); len(other) != 0 || !strings.Contains(raw, "[]") {
		t.Errorf("another address = %s, want an empty list", raw)
	}
}

func TestNewestFirst(t *testing.T) {
	t.Parallel()
	base := start(t, &hook{status: http.StatusOK, values: resolved()})
	post(t, base, request("c1:1", "email"))
	post(t, base, request("c1:2", "email"))
	got, raw := messages(t, base, "ada@example.org")
	if len(got) != 2 || got[0]["request_id"] != "c1:2" {
		t.Errorf("messages = %s, want c1:2 first", raw)
	}
}

func TestSameIDOnce(t *testing.T) {
	t.Parallel()
	base := start(t, &hook{status: http.StatusOK, values: resolved()})
	for range 2 {
		if got := post(t, base, request("c1:1", "email")); got != http.StatusAccepted {
			t.Fatalf("status = %d, want 202", got)
		}
	}
	if got, raw := messages(t, base, "ada@example.org"); len(got) != 1 {
		t.Errorf("messages = %s, want one", raw)
	}
	if got := post(t, base, request("c1:1", "sms")); got != http.StatusConflict {
		t.Errorf("another body under the same id = %d, want 409", got)
	}
}

func TestDropsClosedReference(t *testing.T) {
	t.Parallel()
	base := start(t, &hook{status: http.StatusOK, values: map[string]string{recipient: "ada@example.org"}})
	if got := post(t, base, request("c1:1", "email")); got != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", got)
	}
	if got, raw := messages(t, base, "ada@example.org"); len(got) != 0 {
		t.Errorf("messages = %s, want none: the code's challenge is closed", raw)
	}
}

// TestUnresolvedIsRetried: a request that could not be resolved is refused with 503 and not
// remembered, so that auth1's retry delivers it.
func TestUnresolvedIsRetried(t *testing.T) {
	t.Parallel()
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusForbidden} {
		h := &hook{status: status, values: resolved()}
		base := start(t, h)
		if got := post(t, base, request("c1:1", "email")); got != http.StatusServiceUnavailable {
			t.Errorf("hook %d: status = %d, want 503", status, got)
		}
		h.mu.Lock()
		h.status = http.StatusOK
		h.mu.Unlock()
		if got := post(t, base, request("c1:1", "email")); got != http.StatusAccepted {
			t.Errorf("retry after %d: status = %d, want 202", status, got)
		}
		if got, raw := messages(t, base, "ada@example.org"); len(got) != 1 {
			t.Errorf("after the retry, messages = %s, want one", raw)
		}
	}
}

func TestRefusesBadRequests(t *testing.T) {
	t.Parallel()
	h := &hook{status: http.StatusOK, values: resolved()}
	base := start(t, h)
	for _, body := range []string{`{`, `{}`, `{"request_id":"x"}`} {
		if got := post(t, base, body); got != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", body, got)
		}
	}
	if len(h.calls) != 0 {
		t.Errorf("%d hook calls, want none", len(h.calls))
	}
}

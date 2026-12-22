package browser_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/browser"
	"github.com/arafat-hasan/auth1/internal/http/problem"
)

const (
	allowed = "https://web.example.com"
	other   = "https://evil.example.net"
)

// routes is a fake route table: a browser operation, a service operation and the form-encoded
// token endpoint. Any other path matches nothing.
var routes = map[string]gen.Operation{
	"/v1/sessions/refresh": {Method: http.MethodPost, Browser: true},
	"/v1/sessions/current": {Method: http.MethodDelete, Browser: true},
	"/v1/me":               {Method: http.MethodGet, Browser: true},
	"/v1/introspect":       {Method: http.MethodPost, Security: []string{"workload"}},
	"/v1/oauth/token":      {Method: http.MethodPost},
}

func match(r *http.Request) (string, gen.Operation, bool) {
	op, ok := routes[r.URL.Path]
	return r.URL.Path, op, ok
}

func newBrowser(t *testing.T) *browser.Browser {
	t.Helper()
	b, err := browser.New(browser.Options{Origins: []string{allowed, "https://other-client.example.com"}, Match: match,
		Problems: problem.New(slog.New(slog.DiscardHandler))})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// serve runs r through CORS then Guard, as the router installs them, and reports whether the
// handler behind them ran, with the refresh cookie it saw.
func serve(t *testing.T, r *http.Request) (*httptest.ResponseRecorder, bool, string) {
	t.Helper()
	b := newBrowser(t)
	reached, cookie := false, ""
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		cookie, _ = browser.RefreshCookie(r.Context())
		w.WriteHeader(http.StatusOK)
	})
	rec := httptest.NewRecorder()
	b.CORS(b.Guard(next)).ServeHTTP(rec, r)
	return rec, reached, cookie
}

type req struct {
	method, path, origin, contentType, body string
	cookie                                  bool
}

func (q req) build() *http.Request {
	r := httptest.NewRequest(q.method, q.path, strings.NewReader(q.body))
	if q.body == "" {
		r = httptest.NewRequest(q.method, q.path, nil)
	}
	if q.origin != "" {
		r.Header.Set("Origin", q.origin)
	}
	if q.contentType != "" {
		r.Header.Set("Content-Type", q.contentType)
	}
	if q.cookie {
		r.AddCookie(&http.Cookie{Name: browser.CookieName, Value: "the-refresh-token", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	return r
}

func wantRefused(t *testing.T, rec *httptest.ResponseRecorder, reached bool, status int, code string) {
	t.Helper()
	if reached {
		t.Error("the handler ran")
	}
	if rec.Code != status {
		t.Errorf("status %d, want %d", rec.Code, status)
	}
	var body struct {
		Code   string `json:"code"`
		Errors []any  `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Code != code {
		t.Errorf("body %s (%v), want code %s", rec.Body, err, code)
	}
	if len(body.Errors) != 0 {
		t.Errorf("errors %v, want none", body.Errors)
	}
}

func TestGuardRefusesCookieWithoutOrigin(t *testing.T) {
	t.Parallel()
	rec, reached, _ := serve(t, req{method: http.MethodPost, path: "/v1/sessions/refresh", cookie: true}.build())
	wantRefused(t, rec, reached, http.StatusForbidden, "ORIGIN_NOT_ALLOWED")
}

func TestGuardRefusesDisallowedOrigin(t *testing.T) {
	t.Parallel()
	for _, origin := range []string{other, "null", "https://web.example.com.evil.test", "http://web.example.com"} {
		for _, cookie := range []bool{true, false} {
			rec, reached, _ := serve(t, req{method: http.MethodPost, path: "/v1/sessions/refresh", origin: origin, cookie: cookie}.build())
			wantRefused(t, rec, reached, http.StatusForbidden, "ORIGIN_NOT_ALLOWED")
			if rec.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Errorf("%s: a disallowed origin got Access-Control-Allow-Origin", origin)
			}
		}
	}
	// DELETE too.
	rec, reached, _ := serve(t, req{method: http.MethodDelete, path: "/v1/sessions/current", origin: other, cookie: true}.build())
	wantRefused(t, rec, reached, http.StatusForbidden, "ORIGIN_NOT_ALLOWED")
}

func TestGuardContentType(t *testing.T) {
	t.Parallel()
	for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "", "application/jsonx"} {
		rec, reached, _ := serve(t, req{method: http.MethodPost, path: "/v1/sessions/refresh", origin: allowed, contentType: ct, body: `{}`}.build())
		wantRefused(t, rec, reached, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	}
	for _, ct := range []string{"application/json", "application/json; charset=utf-8", "Application/JSON"} {
		if rec, reached, _ := serve(t, req{method: http.MethodPost, path: "/v1/sessions/refresh", origin: allowed, contentType: ct, body: `{}`}.build()); !reached {
			t.Errorf("%q: refused with %d", ct, rec.Code)
		}
	}
	// A body-less request has no Content-Type rule.
	if rec, reached, _ := serve(t, req{method: http.MethodPost, path: "/v1/sessions/refresh", origin: allowed, cookie: true}.build()); !reached {
		t.Errorf("a body-less refresh was refused with %d", rec.Code)
	}
}

func TestGuardNativePasses(t *testing.T) {
	t.Parallel()
	rec, reached, _ := serve(t, req{method: http.MethodPost, path: "/v1/sessions/refresh", contentType: "application/json", body: `{"refresh_token":"x"}`}.build())
	if !reached {
		t.Errorf("a native request (no cookie, no Origin) was refused with %d", rec.Code)
	}
}

func TestGuardSkipsSafeAndService(t *testing.T) {
	t.Parallel()
	for _, q := range []req{
		{method: http.MethodGet, path: "/v1/me", origin: other, cookie: true},
		{method: http.MethodPost, path: "/v1/introspect", origin: other, contentType: "text/plain", body: "x"},
		{method: http.MethodPost, path: "/v1/oauth/token", contentType: "application/x-www-form-urlencoded", body: "a=b"},
		{method: http.MethodPost, path: "/v1/unknown", origin: other, cookie: true},
	} {
		if rec, reached, _ := serve(t, q.build()); !reached {
			t.Errorf("%s %s: refused with %d", q.method, q.path, rec.Code)
		}
	}
}

func TestRefreshCookieStored(t *testing.T) {
	t.Parallel()
	_, reached, cookie := serve(t, req{method: http.MethodPost, path: "/v1/sessions/refresh", origin: allowed, cookie: true}.build())
	if !reached || cookie != "the-refresh-token" {
		t.Errorf("reached %t, cookie %q; want the cookie's value for the handler", reached, cookie)
	}
	_, _, cookie = serve(t, req{method: http.MethodPost, path: "/v1/sessions/refresh", origin: allowed}.build())
	if cookie != "" {
		t.Errorf("cookie %q without one sent", cookie)
	}
}

func TestCORSExactEcho(t *testing.T) {
	t.Parallel()
	rec, _, _ := serve(t, req{method: http.MethodGet, path: "/v1/me", origin: allowed}.build())
	h := rec.Header()
	if h.Get("Access-Control-Allow-Origin") != allowed || h.Get("Access-Control-Allow-Credentials") != "true" {
		t.Errorf("headers %v, want the origin echoed with credentials", h)
	}
	if !strings.Contains(strings.Join(h.Values("Vary"), ","), "Origin") {
		t.Errorf("Vary %v, want Origin", h.Values("Vary"))
	}
	// Refusals carry the headers too, so the browser can read them.
	rec, _, _ = serve(t, req{method: http.MethodPost, path: "/v1/sessions/refresh", origin: allowed, contentType: "text/plain", body: "x"}.build())
	if rec.Header().Get("Access-Control-Allow-Origin") != allowed {
		t.Error("a refusal to an allowed origin lacks Access-Control-Allow-Origin")
	}
}

func TestCORSDisallowedNoHeaders(t *testing.T) {
	t.Parallel()
	for _, origin := range []string{other, ""} {
		rec, _, _ := serve(t, req{method: http.MethodGet, path: "/v1/me", origin: origin}.build())
		for k := range rec.Header() {
			if strings.HasPrefix(k, "Access-Control-") {
				t.Errorf("origin %q: header %s set", origin, k)
			}
		}
		if !strings.Contains(strings.Join(rec.Header().Values("Vary"), ","), "Origin") {
			t.Errorf("origin %q: no Vary: Origin", origin)
		}
	}
}

func TestCORSPreflight(t *testing.T) {
	t.Parallel()
	pre := func(origin string) (*httptest.ResponseRecorder, bool) {
		r := httptest.NewRequest(http.MethodOptions, "/v1/sessions/refresh", nil)
		r.Header.Set("Origin", origin)
		r.Header.Set("Access-Control-Request-Method", "POST")
		r.Header.Set("Access-Control-Request-Headers", "content-type")
		rec, reached, _ := serve(t, r)
		return rec, reached
	}
	rec, reached := pre(allowed)
	if reached || rec.Code != http.StatusNoContent {
		t.Fatalf("status %d, reached %t; want 204 answered by the middleware", rec.Code, reached)
	}
	want := map[string]string{
		"Access-Control-Allow-Origin":      allowed,
		"Access-Control-Allow-Credentials": "true",
		"Access-Control-Allow-Methods":     "GET, POST, PUT, PATCH, DELETE",
		"Access-Control-Allow-Headers":     "Content-Type, Authorization, Idempotency-Key",
		"Access-Control-Max-Age":           "600",
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	rec, reached = pre(other)
	if reached || rec.Code != http.StatusNoContent {
		t.Errorf("disallowed preflight: status %d, reached %t; want 204 from the middleware", rec.Code, reached)
	}
	for k := range rec.Header() {
		if strings.HasPrefix(k, "Access-Control-") {
			t.Errorf("disallowed preflight: header %s set", k)
		}
	}
	// A plain OPTIONS (no preflight headers) is not a preflight.
	r := httptest.NewRequest(http.MethodOptions, "/v1/me", nil)
	if _, reached, _ := serve(t, r); !reached {
		t.Error("a plain OPTIONS was answered as a preflight")
	}
}

func TestNewRefuses(t *testing.T) {
	t.Parallel()
	pw := problem.New(slog.New(slog.DiscardHandler))
	if _, err := browser.New(browser.Options{Problems: pw}); err == nil {
		t.Error("no Match: New succeeded")
	}
	if _, err := browser.New(browser.Options{Match: match}); err == nil {
		t.Error("no Problems: New succeeded")
	}
	if _, err := browser.New(browser.Options{Match: match, Problems: pw, Origins: []string{"*"}}); err == nil {
		t.Error("a wildcard origin: New succeeded")
	}
}

func TestOriginStored(t *testing.T) {
	t.Parallel()
	b := newBrowser(t)
	var got string
	h := b.Guard(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = browser.Origin(r.Context()) }))
	h.ServeHTTP(httptest.NewRecorder(), req{method: http.MethodPost, path: "/v1/sessions/refresh", origin: allowed}.build())
	if got != allowed {
		t.Errorf("Origin = %q, want %q", got, allowed)
	}
}

// TestCookie: the refresh cookie has TDD-04 §4.1's attributes, scoped to the session endpoints
// below the base path; a max age of 0 clears it.
func TestCookie(t *testing.T) {
	t.Parallel()
	if got, want := browser.Cookie("/auth", "tok", 3600), "__Secure-auth1_rt=tok; Path=/auth/v1/sessions; Max-Age=3600; HttpOnly; Secure; SameSite=Strict"; got != want {
		t.Errorf("Cookie = %q, want %q", got, want)
	}
	if got, want := browser.Cookie("", "", 0), "__Secure-auth1_rt=; Path=/v1/sessions; Max-Age=0; HttpOnly; Secure; SameSite=Strict"; got != want {
		t.Errorf("clearing Cookie = %q, want %q", got, want)
	}
}

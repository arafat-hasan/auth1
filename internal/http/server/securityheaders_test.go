package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/browser"
)

// TestSecurityHeaders asks for every kind of answer and wants the headers of TDD-04 §4.3 on each.
func TestSecurityHeaders(t *testing.T) {
	t.Parallel()

	opts := testOptions(t, "/auth")
	web, err := browser.New(browser.Options{Origins: []string{"https://www.example.com"}, Match: gen.Match("/auth"), Problems: opts.Problems})
	if err != nil {
		t.Fatal(err)
	}
	opts.APIMiddleware = []func(http.Handler) http.Handler{web.CORS}
	routes := opts.Routes
	opts.Routes = func(r chi.Router) {
		routes(r)
		r.Get("/v1/cached", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Cache-Control", "public, max-age=300")
		})
	}
	opts.Dev = func(r chi.Router) {
		r.Get("/dev/messages", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("[]")) })
	}
	h := NewRouter(opts)

	for _, tt := range []struct {
		name, method, path, body string
		want                     int
		cache                    string
	}{
		{name: "route", method: "GET", path: "/auth/v1/ping", want: 200},
		{name: "cached route", method: "GET", path: "/auth/v1/cached", want: 200, cache: "public, max-age=300"},
		{name: "panic", method: "GET", path: "/auth/v1/panic", want: 503},
		{name: "unknown path", method: "GET", path: "/auth/nope", want: 404},
		{name: "unknown root path", method: "GET", path: "/nope", want: 404},
		{name: "body over the limit", method: "GET", path: "/auth/v1/ping", body: strings.Repeat("x", MaxBodyBytes+1), want: 413},
		{name: "preflight", method: "OPTIONS", path: "/auth/v1/ping", want: 204},
		{name: "probe", method: "GET", path: "/livez", want: 200},
		{name: "dev route", method: "GET", path: "/dev/messages", want: 200},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
			if tt.method == http.MethodOptions {
				req.Header.Set("Origin", "https://www.example.com")
				req.Header.Set("Access-Control-Request-Method", "GET")
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("status %d, want %d", rec.Code, tt.want)
			}
			cache := tt.cache
			if cache == "" {
				cache = "no-store"
			}
			for name, want := range map[string]string{
				"X-Content-Type-Options":  "nosniff",
				"Content-Security-Policy": "default-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
				"Referrer-Policy":         "no-referrer",
				"Cache-Control":           cache,
				// The proxy's (TDD-08 §8).
				"Strict-Transport-Security": "",
			} {
				if got := strings.Join(rec.Header().Values(name), ", "); got != want {
					t.Errorf("%s %q, want %q", name, got, want)
				}
			}
		})
	}
}

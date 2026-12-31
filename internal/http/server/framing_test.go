package server

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

// TestTraceNotServed: no route answers TRACE, so nothing sends a request's headers back.
func TestTraceNotServed(t *testing.T) {
	t.Parallel()
	h := NewRouter(testOptions(t, ""))
	for _, path := range []string{"/", "/livez", "/v1/ping"} {
		req := httptest.NewRequest(http.MethodTrace, path, nil)
		req.Header.Set("Authorization", "Bearer secret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "secret") {
			t.Errorf("TRACE %s: %d %s; want 404 without the request", path, rec.Code, rec.Body)
		}
	}
}

// TestMessageFraming sends requests whose length is ambiguous, which a proxy and auth1 could read
// differently, over a real connection: each is refused, or read as RFC 9112 §6.3 says.
func TestMessageFraming(t *testing.T) {
	t.Parallel()
	opts := testOptions(t, "")
	routes := opts.Routes
	opts.Routes = func(r chi.Router) {
		routes(r)
		r.Post("/v1/echo", func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(w, r.Body) })
	}
	srv := httptest.NewServer(NewRouter(opts))
	t.Cleanup(srv.Close)

	for _, tt := range []struct {
		name, headers, body string
		status              int
		echo                string
	}{
		{"two lengths", "Content-Length: 1\r\nContent-Length: 2\r\n", "ab", http.StatusBadRequest, ""},
		{"a signed length", "Content-Length: +1\r\n", "a", http.StatusBadRequest, ""},
		{"an unknown transfer coding", "Transfer-Encoding: chunked, identity\r\n", "0\r\n\r\n", http.StatusNotImplemented, ""},
		// The length is ignored: the body ends where the chunks do.
		{"chunks and a length", "Transfer-Encoding: chunked\r\nContent-Length: 3\r\n", "2\r\nab\r\n0\r\n\r\n", http.StatusOK, "ab"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := net.Dial("tcp", srv.Listener.Addr().String()) //nolint:noctx // test server
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.WriteString(c, "POST /v1/echo HTTP/1.1\r\nHost: auth1\r\nConnection: close\r\n"+tt.headers+"\r\n"+tt.body); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != tt.status || tt.echo != "" && string(body) != tt.echo {
				t.Errorf("%d %q; want %d %q", resp.StatusCode, body, tt.status, tt.echo)
			}
		})
	}
}

package notification_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/delivery/notification"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

var _ app.MessageDelivery = (*notification.Adapter)(nil)

const requestID = "0192a7f0-0000-7000-8000-000000000001:1"

// row is a challenge's delivery row, as the relay claims it.
func row(traceparent string) app.DeliveryRow {
	deadline := time.Date(2026, 10, 26, 11, 5, 0, 0, time.FixedZone("CET", 3600))
	return app.DeliveryRow{ID: uuid.MustParse("0192a7f0-0000-7000-8000-0000000000ff"), Request: app.DeliveryRequest{
		RequestID: requestID, Type: "auth.phone_verification_code", Channel: "sms", Locale: "en",
		Recipient: "auth1:identifier:0192a7f0-0000-7000-8000-0000000000aa",
		Variables: map[string]any{"code": "auth1:secret:0192a7f0-0000-7000-8000-000000000001", "remaining_codes": int64(7)},
		Deadline:  &deadline, Traceparent: traceparent,
	}}
}

// call is one request the stub received.
type call struct {
	method, path, query string
	header              http.Header
	body                []byte
}

// stub is a notification service that records each request and answers with handle.
type stub struct {
	srv   *httptest.Server
	mu    sync.Mutex
	calls []call
}

func newStub(t *testing.T, handle http.HandlerFunc) *stub {
	t.Helper()
	s := &stub{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.calls = append(s.calls, call{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, header: r.Header.Clone(), body: body})
		s.mu.Unlock()
		handle(w, r)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

// answering is a stub that answers every request with status, a header and a body holding MARKER.
func answering(t *testing.T, status int) *stub {
	t.Helper()
	return newStub(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Location", "/elsewhere")
		w.Header().Set("X-Detail", "MARKER")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":"MARKER"}`)
	})
}

func (s *stub) recorded() []call {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]call(nil), s.calls...)
}

func newAdapter(t *testing.T, o notification.Options) *notification.Adapter {
	t.Helper()
	a, err := notification.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func send(t *testing.T, a *notification.Adapter, r app.DeliveryRow) app.DeliveryOutcome {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return a.Send(ctx, r)
}

// TestSendOutcomes checks the classification of every answer (TDD-06 §3.2, §8.1): a 2xx is sent;
// 408, 429 and 5xx retry; any other status parks, a redirect included, which is not followed.
// WP-44 "Done when": 202 published, 409 parks, 503 retries.
func TestSendOutcomes(t *testing.T) {
	t.Parallel()
	sent := app.DeliveryOutcome{Result: app.DeliverySent}
	answered := func(r app.DeliveryResult, code int) app.DeliveryOutcome {
		return app.DeliveryOutcome{Result: r, Reason: "notification: service answered " + strconv.Itoa(code)}
	}
	for _, tc := range []struct {
		status int
		want   app.DeliveryOutcome
	}{
		{200, sent},
		{202, sent},
		{204, sent},
		{301, answered(app.DeliveryParked, 301)},
		{302, answered(app.DeliveryParked, 302)},
		{400, answered(app.DeliveryParked, 400)},
		{401, answered(app.DeliveryParked, 401)},
		{403, answered(app.DeliveryParked, 403)},
		{404, answered(app.DeliveryParked, 404)},
		{409, answered(app.DeliveryParked, 409)},
		{413, answered(app.DeliveryParked, 413)},
		{422, answered(app.DeliveryParked, 422)},
		{408, answered(app.DeliveryRetry, 408)},
		{429, answered(app.DeliveryRetry, 429)},
		{500, answered(app.DeliveryRetry, 500)},
		{502, answered(app.DeliveryRetry, 502)},
		{503, answered(app.DeliveryRetry, 503)},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			t.Parallel()
			s := answering(t, tc.status)
			got := send(t, newAdapter(t, notification.Options{URL: s.srv.URL + "/v1/requests"}), row(""))
			if got != tc.want {
				t.Errorf("outcome = %+v, want %+v", got, tc.want)
			}
			calls := s.recorded()
			if len(calls) != 1 || calls[0].path != "/v1/requests" {
				t.Errorf("calls = %d (first %q), want one to /v1/requests: no redirect followed", len(calls), firstPath(calls))
			}
		})
	}
}

func firstPath(calls []call) string {
	if len(calls) == 0 {
		return ""
	}
	return calls[0].path
}

// hanging is a stub that never answers until the client gives up or the test ends.
func hanging(t *testing.T) *stub {
	t.Helper()
	release := make(chan struct{})
	s := newStub(t, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	t.Cleanup(func() { close(release) }) // runs before the server's Close
	return s
}

// TestSendTimeout checks that a service that hangs is a retry, bounded by the send's context and,
// without a deadline, by the adapter's own timeout. WP-44 "Done when": a timeout retries.
func TestSendTimeout(t *testing.T) {
	t.Parallel()
	want := app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: "notification: timed out"}
	t.Run("context", func(t *testing.T) {
		t.Parallel()
		s := hanging(t)
		a := newAdapter(t, notification.Options{URL: s.srv.URL})
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		if got := a.Send(ctx, row("")); got != want {
			t.Errorf("outcome = %+v, want %+v", got, want)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("send took %v, want it bounded by the context", d)
		}
	})
	t.Run("own timeout", func(t *testing.T) {
		t.Parallel()
		s := hanging(t)
		a := newAdapter(t, notification.Options{URL: s.srv.URL, Timeout: 50 * time.Millisecond})
		start := time.Now()
		if got := a.Send(context.Background(), row("")); got != want {
			t.Errorf("outcome = %+v, want %+v", got, want)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("send took %v, want it bounded by Timeout", d)
		}
	})
}

// TestSendSlowHugeBody checks that a 2xx whose body trickles on past the timeout ends the send at
// the timeout, as a retry, rather than holding a sender (review focus 3).
func TestSendSlowHugeBody(t *testing.T) {
	t.Parallel()
	s := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		chunk := bytes.Repeat([]byte("x"), 1024)
		for range 500 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	})
	a := newAdapter(t, notification.Options{URL: s.srv.URL, Timeout: 100 * time.Millisecond})
	start := time.Now()
	want := app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: "notification: timed out"}
	if got := a.Send(context.Background(), row("")); got != want {
		t.Errorf("outcome = %+v, want %+v", got, want)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("send took %v, want it bounded by Timeout", d)
	}
}

// TestSendRequest checks what is POSTed (TDD-06 §5, §8.1): the URL as configured, the headers,
// and the stored request with resolver added, references only, integers as integers, valid
// against the contract's DeliveryRequest (review focus 5).
func TestSendRequest(t *testing.T) {
	t.Parallel()
	s := answering(t, http.StatusAccepted)
	a := newAdapter(t, notification.Options{URL: s.srv.URL + "/v1/requests?tenant=x", UserAgent: "auth1/test"})
	const tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
	if got := send(t, a, row(tp)); got.Result != app.DeliverySent {
		t.Fatalf("outcome = %+v, want sent", got)
	}
	if got := send(t, a, row("")); got.Result != app.DeliverySent {
		t.Fatalf("outcome = %+v, want sent", got)
	}
	calls := s.recorded()
	if len(calls) != 2 {
		t.Fatalf("calls = %d, want 2", len(calls))
	}
	c := calls[0]
	if c.method != http.MethodPost || c.path != "/v1/requests" || c.query != "tenant=x" {
		t.Errorf("request = %s %s?%s, want POST /v1/requests?tenant=x", c.method, c.path, c.query)
	}
	for name, want := range map[string]string{
		"Content-Type": "application/json", "Idempotency-Key": requestID, "User-Agent": "auth1/test",
		"Traceparent": tp, "Authorization": "",
	} {
		if got := c.header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if got := calls[1].header.Values("Traceparent"); len(got) != 0 {
		t.Errorf("traceparent header without one stored = %q, want none", got)
	}

	apitest.New(t).CheckSchema(t, "DeliveryRequest", c.body)
	d := json.NewDecoder(bytes.NewReader(c.body))
	d.UseNumber()
	var got map[string]any
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"request_id": requestID, "type": "auth.phone_verification_code", "channel": "sms", "locale": "en",
		"recipient": "auth1:identifier:0192a7f0-0000-7000-8000-0000000000aa",
		"variables": map[string]any{"code": "auth1:secret:0192a7f0-0000-7000-8000-000000000001", "remaining_codes": json.Number("7")},
		"deadline":  "2026-10-26T10:05:00Z", "traceparent": tp, "resolver": "auth1",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("body (-want +got):\n%s", diff)
	}
	var second map[string]any
	if err := json.Unmarshal(calls[1].body, &second); err != nil {
		t.Fatal(err)
	}
	if _, ok := second["traceparent"]; ok {
		t.Errorf("body without a stored traceparent has one: %s", calls[1].body)
	}
}

// TestSendNotice checks a notice: no deadline in the body, and empty variables sent as {}.
func TestSendNotice(t *testing.T) {
	t.Parallel()
	s := answering(t, http.StatusAccepted)
	r := row("")
	r.Request.Deadline, r.Request.Variables = nil, nil
	if got := send(t, newAdapter(t, notification.Options{URL: s.srv.URL}), r); got.Result != app.DeliverySent {
		t.Fatalf("outcome = %+v, want sent", got)
	}
	body := s.recorded()[0].body
	apitest.New(t).CheckSchema(t, "DeliveryRequest", body)
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["deadline"]; ok {
		t.Errorf("notice body has a deadline: %s", body)
	}
	if v, ok := got["variables"].(map[string]any); !ok || len(v) != 0 {
		t.Errorf("variables = %#v, want {}", got["variables"])
	}
}

// TestSendNetworkAndTLS checks that a refused connection, a certificate that does not verify, a
// connection closed before any answer and a failed DNS lookup are retries, each named by its class
// alone (G-6).
func TestSendNetworkAndTLS(t *testing.T) {
	t.Parallel()
	retry := func(reason string) app.DeliveryOutcome {
		return app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: "notification: " + reason}
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	if got, want := send(t, newAdapter(t, notification.Options{URL: closed.URL}), row("")), retry("connection refused"); got != want {
		t.Errorf("closed server: outcome = %+v, want %+v", got, want)
	}
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }))
	t.Cleanup(tlsSrv.Close)
	if got, want := send(t, newAdapter(t, notification.Options{URL: tlsSrv.URL}), row("")), retry("tls certificate not verified"); got != want {
		t.Errorf("untrusted certificate: outcome = %+v, want %+v", got, want)
	}
	reset := raw(t, func(net.Conn) {})
	if got, want := send(t, newAdapter(t, notification.Options{URL: reset}), row("")), retry("connection reset"); got != want {
		t.Errorf("connection closed unanswered: outcome = %+v, want %+v", got, want)
	}
	dns := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "SECRETHOST", IsNotFound: true}
	}}}
	got := send(t, newAdapter(t, notification.Options{URL: "http://SECRETHOST/v1", Client: dns}), row(""))
	if want := retry("dns lookup failed"); got != want {
		t.Errorf("failed lookup: outcome = %+v, want %+v", got, want)
	}
}

// raw is a server that reads one request and hands the connection to answer, then closes it: for
// answers net/http would not write.
func raw(t *testing.T, answer func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = http.ReadRequest(bufio.NewReader(c))
			answer(c)
			_ = c.Close()
		}
	}()
	return "http://" + l.Addr().String() + "/v1/requests"
}

// TestSendReplyCutOff checks that the status decides when the reply is cut off after it, with the
// send's context still live: a 2xx is sent again, since the service may not have kept the request,
// a retryable status retries and a refusal parks rather than being sent again.
func TestSendReplyCutOff(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		status int
		want   app.DeliveryOutcome
	}{
		{202, app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: "notification: service answered 202, reply cut off"}},
		{409, app.DeliveryOutcome{Result: app.DeliveryParked, Reason: "notification: service answered 409"}},
		{422, app.DeliveryOutcome{Result: app.DeliveryParked, Reason: "notification: service answered 422"}},
		{503, app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: "notification: service answered 503"}},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			t.Parallel()
			u := raw(t, func(c net.Conn) {
				_, _ = fmt.Fprintf(c, "HTTP/1.1 %d X\r\nContent-Length: 100\r\n\r\n0123456789", tc.status)
			})
			if got := send(t, newAdapter(t, notification.Options{URL: u}), row("")); got != tc.want {
				t.Errorf("outcome = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestSendLongReply checks that a reply longer than the part read is still classified by its
// status.
func TestSendLongReply(t *testing.T) {
	t.Parallel()
	s := newStub(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write(bytes.Repeat([]byte("x"), 1<<20))
	})
	if got := send(t, newAdapter(t, notification.Options{URL: s.srv.URL}), row("")); got != (app.DeliveryOutcome{Result: app.DeliverySent}) {
		t.Errorf("outcome = %+v, want sent", got)
	}
}

// TestSendBadTraceparent checks that a stored traceparent that cannot be a header value is left
// out of the headers, so the request still goes, and stays in the body.
func TestSendBadTraceparent(t *testing.T) {
	t.Parallel()
	s := answering(t, http.StatusAccepted)
	const bad = "00-abc\nInjected: yes"
	if got := send(t, newAdapter(t, notification.Options{URL: s.srv.URL}), row(bad)); got.Result != app.DeliverySent {
		t.Fatalf("outcome = %+v, want sent", got)
	}
	c := s.recorded()[0]
	if got := c.header.Values("Traceparent"); len(got) != 0 {
		t.Errorf("traceparent header = %q, want none", got)
	}
	if got := c.header.Get("Injected"); got != "" {
		t.Errorf("Injected header = %q, want none", got)
	}
	var b map[string]any
	if err := json.Unmarshal(c.body, &b); err != nil {
		t.Fatal(err)
	}
	if b["traceparent"] != bad {
		t.Errorf("body traceparent = %q, want the stored value", b["traceparent"])
	}
}

// TestSendOwnClient checks that a client given in Options is used and still follows no redirect,
// whatever its own CheckRedirect says.
func TestSendOwnClient(t *testing.T) {
	t.Parallel()
	s := answering(t, http.StatusFound)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
	got := send(t, newAdapter(t, notification.Options{URL: s.srv.URL + "/v1/requests", Client: c}), row(""))
	if want := (app.DeliveryOutcome{Result: app.DeliveryParked, Reason: "notification: service answered 302"}); got != want {
		t.Errorf("outcome = %+v, want %+v", got, want)
	}
	if calls := s.recorded(); len(calls) != 1 {
		t.Errorf("calls = %d, want 1: no redirect followed", len(calls))
	}
	if c.CheckRedirect(nil, nil) != nil {
		t.Error("New changed the caller's client")
	}
}

// TestSendEndedContext checks that a send whose context has already ended reaches nothing and is
// a retry (review focus 4).
func TestSendEndedContext(t *testing.T) {
	t.Parallel()
	s := answering(t, http.StatusAccepted)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got := newAdapter(t, notification.Options{URL: s.srv.URL}).Send(ctx, row(""))
	if want := (app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: "notification: timed out"}); got != want {
		t.Errorf("outcome = %+v, want %+v", got, want)
	}
	if n := len(s.recorded()); n != 0 {
		t.Errorf("calls = %d, want none", n)
	}
}

// TestSendBadRequestID checks that a request id that cannot be a header value parks without
// sending, rather than failing as a request and retrying until max_attempts (review focus 1).
func TestSendBadRequestID(t *testing.T) {
	t.Parallel()
	s := answering(t, http.StatusAccepted)
	a := newAdapter(t, notification.Options{URL: s.srv.URL})
	want := app.DeliveryOutcome{Result: app.DeliveryParked, Reason: "notification: the request id is not a header value"}
	for _, id := range []string{"", "a\nb", "a b", "é"} {
		r := row("")
		r.Request.RequestID = id
		if got := send(t, a, r); got != want {
			t.Errorf("request id %q: outcome = %+v, want %+v", id, got, want)
		}
	}
	if n := len(s.recorded()); n != 0 {
		t.Errorf("calls = %d, want none", n)
	}
}

// TestReasonsHoldNoReply checks that no reason holds the service's reply or the URL's path and
// query, which may carry a key (G-6, review focus 2).
func TestReasonsHoldNoReply(t *testing.T) {
	t.Parallel()
	const path = "/p/SECRETPATH?key=SECRETQ"
	var reasons []string
	for _, status := range []int{400, 409, 503} {
		s := answering(t, status)
		reasons = append(reasons, send(t, newAdapter(t, notification.Options{URL: s.srv.URL + path}), row("")).Reason)
	}
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	reasons = append(reasons, send(t, newAdapter(t, notification.Options{URL: closed.URL + path}), row("")).Reason)
	for _, r := range reasons {
		for _, secret := range []string{"MARKER", "SECRETPATH", "SECRETQ", "127.0.0.1"} {
			if strings.Contains(r, secret) {
				t.Errorf("reason %q holds %s", r, secret)
			}
		}
	}
}

// TestNewRefuses checks the URLs New refuses: not absolute http or https, or with user information.
func TestNewRefuses(t *testing.T) {
	t.Parallel()
	for _, u := range []string{"", "ftp://h/x", "/relative", "notification/v1", "http://user:pw@h/x", "http:///x"} {
		if _, err := notification.New(notification.Options{URL: u}); err == nil {
			t.Errorf("New(%q) = nil error, want refused", u)
		} else if strings.Contains(err.Error(), "pw") {
			t.Errorf("New(%q) error %q holds the password", u, err)
		}
	}
}

// TestRedaction checks that the options and the adapter print the URL as scheme and host alone,
// under every fmt verb and slog.
func TestRedaction(t *testing.T) {
	t.Parallel()
	o := notification.Options{URL: "http://notification:8080/p/SECRETPATH?key=SECRETQ", UserAgent: "auth1/test"}
	a := newAdapter(t, o)
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("x", "options", o, "adapter", a)
	for _, out := range []string{
		fmt.Sprintf("%v", o), fmt.Sprintf("%+v", o), fmt.Sprintf("%#v", o), fmt.Sprintf("%s", o), //nolint:gocritic // each verb is the test
		fmt.Sprintf("%v", a), fmt.Sprintf("%+v", a), fmt.Sprintf("%#v", a), fmt.Sprintf("%s", a), //nolint:gocritic // each verb is the test
		logged.String(),
	} {
		if !strings.Contains(out, "http://notification:8080") || strings.Contains(out, "SECRET") {
			t.Errorf("printed %q, want the scheme and host alone", out)
		}
	}
}

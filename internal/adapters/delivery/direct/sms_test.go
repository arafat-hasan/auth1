package direct_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/adapters/delivery/direct"
	"github.com/arafat-hasan/auth1/internal/app"
)

type smsCall struct {
	method, auth, key, contentType string
	body                           map[string]any
}

// smsServer answers every request with status and records it.
func smsServer(t *testing.T, status int, extra http.Header) (*httptest.Server, *[]smsCall) {
	t.Helper()
	var calls []smsCall
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := smsCall{method: r.Method, auth: r.Header.Get("Authorization"), key: r.Header.Get("Idempotency-Key"),
			contentType: r.Header.Get("Content-Type")}
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &c.body)
		calls = append(calls, c)
		for k, v := range extra {
			w.Header()[k] = v
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":"MARKER +447700900123"}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func newSMS(t *testing.T, srv *httptest.Server) *direct.SMS {
	t.Helper()
	s, err := direct.NewSMS(direct.SMSOptions{URL: srv.URL + "/send", Sender: "Example", Token: "tok", Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sendSMS(t *testing.T, s *direct.SMS) app.DeliveryOutcome {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	return s.Send(ctx, "0192a7f0-0000-7000-8000-000000000001:1", "+447700900123", direct.Rendered{Text: "Your code is 123456"})
}

func TestSMSSend(t *testing.T) {
	srv, calls := smsServer(t, http.StatusAccepted, nil)
	if out := sendSMS(t, newSMS(t, srv)); out.Result != app.DeliverySent {
		t.Fatalf("outcome %+v, want sent", out)
	}
	if len(*calls) != 1 {
		t.Fatalf("%d calls, want 1", len(*calls))
	}
	c := (*calls)[0]
	if c.method != http.MethodPost || c.auth != "Bearer tok" || c.key != "0192a7f0-0000-7000-8000-000000000001:1" ||
		!strings.HasPrefix(c.contentType, "application/json") {
		t.Errorf("request %+v", c)
	}
	want := map[string]any{"to": "+447700900123", "text": "Your code is 123456", "sender": "Example"}
	if len(c.body) != len(want) {
		t.Errorf("body %v, want %v", c.body, want)
	}
	for k, v := range want {
		if c.body[k] != v {
			t.Errorf("body[%s] = %v, want %v", k, c.body[k], v)
		}
	}
}

func TestSMSNoSender(t *testing.T) {
	srv, calls := smsServer(t, http.StatusOK, nil)
	s, err := direct.NewSMS(direct.SMSOptions{URL: srv.URL, Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if out := sendSMS(t, s); out.Result != app.DeliverySent {
		t.Fatalf("outcome %+v", out)
	}
	c := (*calls)[0]
	if _, ok := c.body["sender"]; ok || c.auth != "" {
		t.Errorf("request %+v: want no sender and no Authorization", c)
	}
}

func TestSMSStatuses(t *testing.T) {
	for _, c := range []struct {
		status int
		want   app.DeliveryResult
	}{
		{200, app.DeliverySent}, {204, app.DeliverySent},
		{408, app.DeliveryRetry}, {429, app.DeliveryRetry}, {500, app.DeliveryRetry}, {503, app.DeliveryRetry},
		{400, app.DeliveryParked}, {401, app.DeliveryParked}, {404, app.DeliveryParked}, {422, app.DeliveryParked},
		{301, app.DeliveryParked}, {307, app.DeliveryParked},
	} {
		t.Run(strconv.Itoa(c.status), func(t *testing.T) {
			extra := http.Header{}
			if c.status >= 300 && c.status < 400 {
				extra.Set("Location", "/elsewhere")
			}
			srv, calls := smsServer(t, c.status, extra)
			out := sendSMS(t, newSMS(t, srv))
			if out.Result != c.want {
				t.Errorf("outcome %+v, want %v", out, c.want)
			}
			if len(*calls) != 1 {
				t.Errorf("%d calls, want 1 (no redirect followed)", len(*calls))
			}
			if out.Result != app.DeliverySent && (out.Reason == "" || strings.Contains(out.Reason, "MARKER") ||
				strings.Contains(out.Reason, "+44") || strings.Contains(out.Reason, "127.0.0.1")) {
				t.Errorf("reason %q: want a fixed text with neither the body, the number nor the URL", out.Reason)
			}
		})
	}
}

func TestSMSNetworkFailure(t *testing.T) {
	srv, _ := smsServer(t, 200, nil)
	s := newSMS(t, srv)
	srv.Close()
	if out := sendSMS(t, s); out.Result != app.DeliveryRetry || strings.Contains(out.Reason, "127.0.0.1") {
		t.Errorf("outcome %+v, want retry without the URL", out)
	}
}

func TestSMSHangBounded(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	s := newSMS(t, srv)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	out := s.Send(ctx, "r:1", "+447700900123", direct.Rendered{Text: "x"})
	if d := time.Since(start); d > 2*time.Second || out.Result != app.DeliveryRetry {
		t.Errorf("outcome %+v after %v, want a retry within the context", out, d)
	}
}

func TestNewSMSRefuses(t *testing.T) {
	for name, o := range map[string]direct.SMSOptions{
		"no URL":       {},
		"relative URL": {URL: "/send"},
		"ftp URL":      {URL: "ftp://example.com/send"},
		"with user":    {URL: "https://u:p@example.com/send"}, //nolint:gosec // refused for holding user information
	} {
		if _, err := direct.NewSMS(o); err == nil {
			t.Errorf("%s: NewSMS succeeded", name)
		}
	}
}

// TestSMSRedacted: the transport and its options print and log without the token or the URL's
// path and query, where a gateway may take a key.
func TestSMSRedacted(t *testing.T) {
	o := direct.SMSOptions{URL: "https://sms.example.com/send?key=KEY-MARK", Sender: "Example", Token: "TOK-MARK"}
	s, err := direct.NewSMS(o)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "s", s, "o", o)
	for _, out := range []string{
		fmt.Sprint(s, o), fmt.Sprintf("%v %+v %#v %s", s, s, s, s), fmt.Sprintf("%v %+v %#v %s", *s, *s, *s, *s),
		fmt.Sprintf("%v %+v %#v %s", o, o, o, o), fmt.Sprintf("%+v", &o), log.String(),
	} {
		if strings.Contains(out, "MARK") {
			t.Errorf("secret printed: %s", out)
		}
	}
	if !strings.Contains(fmt.Sprint(s), "sms.example.com") {
		t.Errorf("%v: want the host", s)
	}
}

package handlers_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/http/clientip"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/handlers"
	"github.com/arafat-hasan/auth1/internal/http/health"
	"github.com/arafat-hasan/auth1/internal/http/middleware/caller"
	"github.com/arafat-hasan/auth1/internal/http/problem"
	"github.com/arafat-hasan/auth1/internal/http/server"
	"github.com/arafat-hasan/auth1/internal/telemetry"
	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

const gateway = "spiffe://example.org/ns/edge/sa/gateway"

// fakeIntrospection records the tokens it is given and answers res or err.
type fakeIntrospection struct {
	tokens []string
	res    app.Introspected
	err    error
}

func (f *fakeIntrospection) Introspect(_ context.Context, c app.ServiceCaller, token string) (app.Introspected, error) {
	if c.ID != gateway {
		return app.Introspected{}, &domain.Error{Code: domain.CodeTokenInvalid, Detail: "caller not passed"}
	}
	f.tokens = append(f.tokens, token)
	return f.res, f.err
}

// introspectRig serves the API behind the caller middleware, the gateway holding
// tokens:introspect from the loopback sidecar, and reads the introspection counter.
type introspectRig struct {
	h      http.Handler
	reader *sdkmetric.ManualReader
}

func newIntrospectRig(t *testing.T, in handlers.Introspection) introspectRig {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	hist, err := noop.NewMeterProvider().Meter("test").Float64Histogram("d")
	if err != nil {
		t.Fatal(err)
	}
	reader := sdkmetric.NewManualReader()
	m := telemetry.NewMetrics(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	count, err := m.Counter("auth1_introspections_total")
	if err != nil {
		t.Fatal(err)
	}
	denied, err := m.Counter("auth1_service_calls_denied_total")
	if err != nil {
		t.Fatal(err)
	}
	api, err := handlers.NewAPI(keySet{}, handlers.MetadataOptions{Issuer: "https://id.example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if in != nil {
		api = api.WithIntrospection(in, count)
	}
	pw := problem.New(logger)
	callers, err := caller.New(caller.Options{
		Mode: caller.ModeMesh, Source: caller.SourceHeader, Header: "X-Forwarded-Client-Cert",
		Format: caller.FormatXFCC, TrustedSidecars: []string{"127.0.0.1/32"},
		Callers:  map[string][]string{gateway: {"tokens:introspect"}},
		Problems: pw, Audit: okAudit{}, Denied: denied, Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	ips, err := clientip.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return introspectRig{reader: reader, h: server.NewRouter(server.Options{
		Logger: logger, Problems: pw, ClientIP: ips,
		TracerProvider: tracenoop.NewTracerProvider(), Propagator: propagation.TraceContext{},
		RequestDuration: hist, Health: health.New(logger), Routes: gen.Routes(api, pw),
		APIMiddleware: []func(http.Handler) http.Handler{callers.Middleware},
	})}
}

func introspectRequest(form url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/introspect", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-Forwarded-Client-Cert", "Hash=abc;URI="+gateway)
	r.RemoteAddr = "127.0.0.1:41000"
	return r
}

// introspected is an answer: status, headers without Date and X-Request-Id, and the raw body.
type introspected struct {
	status int
	header http.Header
	body   []byte
}

// introspect posts form and checks the exchange against the contract.
func (r introspectRig) introspect(t *testing.T, form url.Values) introspected {
	t.Helper()
	resp := apitest.New(t).Serve(t, r.h, introspectRequest(form))
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	// Date and the request id differ per request, whatever the answer.
	resp.Header.Del("Date")
	resp.Header.Del("X-Request-Id")
	return introspected{status: resp.StatusCode, header: resp.Header, body: raw}
}

// counts returns auth1_introspections_total by its attribute set, rendered "k=v,k=v".
func (r introspectRig) counts(t *testing.T) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := r.reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, met := range sm.Metrics {
			if met.Name != "auth1_introspections_total" {
				continue
			}
			for _, dp := range met.Data.(metricdata.Sum[int64]).DataPoints {
				var kv []string
				for _, a := range dp.Attributes.ToSlice() {
					kv = append(kv, string(a.Key)+"="+a.Value.AsString())
				}
				out[strings.Join(kv, ",")] += dp.Value
			}
		}
	}
	return out
}

// introIAT is the issue time of activeAnswer's token.
var introIAT = time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)

// activeAnswer is a restricted token whose account is banned now.
func activeAnswer() app.Introspected {
	return app.Introspected{Active: &app.ActiveToken{Status: account.StatusBanned, Claims: app.AccessClaims{
		Subject:   uuid.MustParse("019a4a3e-0000-7000-8000-0000000000a1"),
		SessionID: uuid.MustParse("019a4a3e-0000-7000-8000-0000000000b1"),
		ID:        uuid.MustParse("019a4a3e-0000-7000-8000-0000000000c1"),
		Audience:  "https://auth.example.com/self", ClientID: "web", Roles: []string{},
		AMR: []string{"pwd", "otp", "mfa"}, ExpiresAt: introIAT.Add(15 * time.Minute), IssuedAt: introIAT,
	}}}
}

func TestIntrospectTokenActive(t *testing.T) {
	t.Parallel()
	in := &fakeIntrospection{res: activeAnswer()}
	got := newIntrospectRig(t, in).introspect(t, url.Values{"token": {"tok"}})
	if got.status != http.StatusOK || got.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d, Cache-Control %q; want 200 no-store", got.status, got.header.Get("Cache-Control"))
	}
	var body map[string]any
	if err := json.Unmarshal(got.body, &body); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"active": true, "sub": "019a4a3e-0000-7000-8000-0000000000a1", "aud": "https://auth.example.com/self",
		"sid": "019a4a3e-0000-7000-8000-0000000000b1", "client_id": "web", "roles": []any{}, "status": "banned",
		"amr": []any{"pwd", "otp", "mfa"}, "exp": float64(introIAT.Add(15 * time.Minute).Unix()),
		"iat": float64(introIAT.Unix()), "jti": "019a4a3e-0000-7000-8000-0000000000c1",
	}
	if d := cmp.Diff(want, body); d != "" {
		t.Errorf("body (-want +got):\n%s", d)
	}
	if d := cmp.Diff([]string{"tok"}, in.tokens); d != "" {
		t.Errorf("tokens passed (-want +got):\n%s", d)
	}
}

// TestIntrospectTokenInactiveIdentical: inactive answers, whatever the reason the use case had,
// are the same bytes with the same headers.
func TestIntrospectTokenInactiveIdentical(t *testing.T) {
	t.Parallel()
	rig := newIntrospectRig(t, &fakeIntrospection{})
	var first introspected
	for i, tok := range []string{"forged", "revoked", "deleted"} {
		got := rig.introspect(t, url.Values{"token": {tok}})
		if got.status != http.StatusOK || string(got.body) != "{\"active\":false}\n" || got.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%q: status %d, body %q, Cache-Control %q", tok, got.status, got.body, got.header.Get("Cache-Control"))
		}
		if i == 0 {
			first = got
			continue
		}
		if d := cmp.Diff(first.header, got.header); d != "" {
			t.Errorf("%q: headers differ (-first +got):\n%s", tok, d)
		}
	}
}

func TestIntrospectTokenHint(t *testing.T) {
	t.Parallel()
	rig := newIntrospectRig(t, &fakeIntrospection{})
	for _, hint := range []string{"", "access_token"} {
		form := url.Values{"token": {"tok"}}
		if hint != "" {
			form.Set("token_type_hint", hint)
		}
		if got := rig.introspect(t, form); got.status != http.StatusOK {
			t.Errorf("hint %q: status %d, want 200", hint, got.status)
		}
	}
	w := httptest.NewRecorder()
	rig.h.ServeHTTP(w, introspectRequest(url.Values{"token": {"tok"}, "token_type_hint": {"refresh_token"}}))
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "token_type_hint") {
		t.Errorf("hint refresh_token: status %d %s; want 422 naming token_type_hint", w.Code, w.Body)
	}
	want := map[string]int64{"active=false,caller=" + gateway: 2}
	if d := cmp.Diff(want, rig.counts(t)); d != "" {
		t.Errorf("the refused hint is counted (-want +got):\n%s", d)
	}
}

// TestIntrospectTokenRequired: a request without a token, an empty one, or a JSON body (which
// binds no token) is 422 naming token, never an inactive answer, and is not counted.
func TestIntrospectTokenRequired(t *testing.T) {
	t.Parallel()
	in := &fakeIntrospection{}
	rig := newIntrospectRig(t, in)
	jsonBody := introspectRequest(nil)
	jsonBody.Body = io.NopCloser(strings.NewReader(`{"token":"tok"}`))
	jsonBody.Header.Set("Content-Type", "application/json")
	for name, r := range map[string]*http.Request{
		"no token":    introspectRequest(url.Values{"token_type_hint": {"access_token"}}),
		"empty token": introspectRequest(url.Values{"token": {""}}),
		"json body":   jsonBody,
	} {
		w := httptest.NewRecorder()
		rig.h.ServeHTTP(w, r)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"token"`) {
			t.Errorf("%s: status %d %s; want 422 naming token", name, w.Code, w.Body)
		}
	}
	if len(in.tokens) != 0 {
		t.Errorf("tokens passed = %q", in.tokens)
	}
	if c := rig.counts(t); len(c) != 0 {
		t.Errorf("counted %v", c)
	}
}

// TestIntrospectTokenQuery: a token in the query string is refused, with or without one in the
// body, so a credential never comes from the URL, where proxies log it.
func TestIntrospectTokenQuery(t *testing.T) {
	t.Parallel()
	in := &fakeIntrospection{}
	rig := newIntrospectRig(t, in)
	for name, form := range map[string]url.Values{"query only": nil, "query and body": {"token": {"tok"}}} {
		r := introspectRequest(form)
		r.URL.RawQuery = "token=tok"
		w := httptest.NewRecorder()
		rig.h.ServeHTTP(w, r)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "VALIDATION_FAILED") {
			t.Errorf("%s: status %d %s; want 422 VALIDATION_FAILED", name, w.Code, w.Body)
		}
	}
	if len(in.tokens) != 0 {
		t.Errorf("tokens passed = %q", in.tokens)
	}
}

// TestIntrospectTokenTwoValues: two token values are never joined into one; the use case sees at
// most one of them as it was sent.
func TestIntrospectTokenTwoValues(t *testing.T) {
	t.Parallel()
	in := &fakeIntrospection{}
	w := httptest.NewRecorder()
	newIntrospectRig(t, in).h.ServeHTTP(w, introspectRequest(url.Values{"token": {"one", " two "}}))
	switch w.Code {
	case http.StatusOK:
		if len(in.tokens) != 1 || (in.tokens[0] != "one" && in.tokens[0] != " two ") {
			t.Errorf("tokens passed = %q", in.tokens)
		}
	case http.StatusUnprocessableEntity:
		if len(in.tokens) != 0 {
			t.Errorf("422, yet tokens passed = %q", in.tokens)
		}
	default:
		t.Errorf("status %d, want 200 or 422", w.Code)
	}
}

func TestIntrospectTokenFault(t *testing.T) {
	t.Parallel()
	rig := newIntrospectRig(t, &fakeIntrospection{err: &domain.Error{Code: domain.CodeUnavailable, Detail: "down"}})
	got := rig.introspect(t, url.Values{"token": {"tok"}})
	if got.status != http.StatusServiceUnavailable || !strings.Contains(string(got.body), "UNAVAILABLE") {
		t.Errorf("status %d %s; want 503 UNAVAILABLE", got.status, got.body)
	}
	if c := rig.counts(t); len(c) != 0 {
		t.Errorf("counted %v", c)
	}
}

func TestIntrospectTokenCounts(t *testing.T) {
	t.Parallel()
	in := &fakeIntrospection{res: activeAnswer()}
	rig := newIntrospectRig(t, in)
	rig.introspect(t, url.Values{"token": {"tok"}})
	in.res = app.Introspected{}
	rig.introspect(t, url.Values{"token": {"tok"}})
	rig.introspect(t, url.Values{"token": {"tok"}})
	want := map[string]int64{"active=true,caller=" + gateway: 1, "active=false,caller=" + gateway: 2}
	if d := cmp.Diff(want, rig.counts(t)); d != "" {
		t.Errorf("counts (-want +got):\n%s", d)
	}
}

func TestIntrospectTokenUnmounted(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	newIntrospectRig(t, nil).h.ServeHTTP(w, introspectRequest(url.Values{"token": {"tok"}}))
	if w.Code != http.StatusNotImplemented {
		t.Errorf("status %d, want 501", w.Code)
	}
}

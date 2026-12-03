package handlers_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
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

const notifier = "spiffe://example.org/ns/notify/sa/notifier"

// fakeHook records the request and answers with res or err.
type fakeHook struct {
	req app.HookRequest
	res app.Resolution
	err error
}

func (f *fakeHook) Hook(_ context.Context, r app.HookRequest) (app.Resolution, error) {
	f.req = r
	return f.res, f.err
}

// okAudit accepts every entry.
type okAudit struct{}

func (okAudit) Write(_ context.Context, e app.AuditEntry) error { return e.Check() }

// resolverRig serves the API behind the caller middleware, with the notifier allowed
// delivery:resolve from the loopback sidecar, and reads the resolver counter.
type resolverRig struct {
	h      http.Handler
	reader *sdkmetric.ManualReader
}

func newResolverRig(t *testing.T, hook handlers.Resolver) resolverRig {
	t.Helper()
	return buildResolverRig(t, hook, true)
}

// buildResolverRig is newResolverRig, mounting the hook with no counter unless counted.
func buildResolverRig(t *testing.T, hook handlers.Resolver, counted bool) resolverRig {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	hist, err := noop.NewMeterProvider().Meter("test").Float64Histogram("d")
	if err != nil {
		t.Fatal(err)
	}
	reader := sdkmetric.NewManualReader()
	m := telemetry.NewMetrics(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	requests, err := m.Counter("auth1_resolver_requests_total")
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
	if hook != nil && counted {
		api = api.WithResolver(hook, requests)
	} else if hook != nil {
		api = api.WithResolver(hook, nil)
	}
	pw := problem.New(logger)
	callers, err := caller.New(caller.Options{
		Mode: caller.ModeMesh, Source: caller.SourceHeader, Header: "X-Forwarded-Client-Cert",
		Format: caller.FormatXFCC, TrustedSidecars: []string{"127.0.0.1/32"},
		Callers:  map[string][]string{notifier: {"delivery:resolve"}},
		Problems: pw, Audit: okAudit{}, Denied: denied, Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	ips, err := clientip.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return resolverRig{reader: reader, h: server.NewRouter(server.Options{
		Logger: logger, Problems: pw, ClientIP: ips,
		TracerProvider: tracenoop.NewTracerProvider(), Propagator: propagation.TraceContext{},
		RequestDuration: hist, Health: health.New(logger), Routes: gen.Routes(api, pw),
		APIMiddleware: []func(http.Handler) http.Handler{callers.Middleware},
	})}
}

func resolveRequest(body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/hooks/delivery/resolve", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Forwarded-Client-Cert", "Hash=abc;URI="+notifier)
	r.Header.Set("Auth1-Actor", "ops:42")
	r.RemoteAddr = "127.0.0.1:41000"
	return r
}

// answered is the status and headers of a served response.
type answered struct {
	StatusCode int
	Header     http.Header
}

// resolve posts body and checks the exchange against the contract.
func (r resolverRig) resolve(t *testing.T, body string) (answered, map[string]any) {
	t.Helper()
	resp := apitest.New(t).Serve(t, r.h, resolveRequest(body))
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("body %s: %v", raw, err)
	}
	return answered{StatusCode: resp.StatusCode, Header: resp.Header}, out
}

// counts returns auth1_resolver_requests_total by result.
func (r resolverRig) counts(t *testing.T) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := r.reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, met := range sm.Metrics {
			if met.Name != "auth1_resolver_requests_total" {
				continue
			}
			for _, dp := range met.Data.(metricdata.Sum[int64]).DataPoints {
				v, _ := dp.Attributes.Value(attribute.Key("result"))
				out[v.AsString()] += dp.Value
			}
		}
	}
	return out
}

const (
	codeRef  = "auth1:secret:0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7a8b"
	recipRef = "auth1:identifier:0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7a8c"
)

func resolveBody(refs ...string) string {
	b, _ := json.Marshal(map[string]any{"request_id": "0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7a8b:1",
		"type": "auth.phone_verification_code", "references": refs})
	return string(b)
}

// TestResolveAnswers: 200 with the values, Cache-Control: no-store, the request passed on with the
// caller and its actor, and the call counted by its result.
func TestResolveAnswers(t *testing.T) {
	t.Parallel()
	hook := &fakeHook{res: app.Resolution{Values: map[string]string{codeRef: "123456"}, Resolved: 1, Omitted: 1,
		Result: app.ResolvePartial}}
	rig := newResolverRig(t, hook)
	resp, body := rig.resolve(t, resolveBody(codeRef, recipRef))
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d, Cache-Control %q; want 200 no-store", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	if v := body["values"].(map[string]any); len(v) != 1 || v[codeRef] != "123456" {
		t.Errorf("values = %v", v)
	}
	want := app.HookRequest{RequestID: "0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7a8b:1", Type: "auth.phone_verification_code",
		References: []string{codeRef, recipRef}, CallerID: notifier, OnBehalf: "ops:42"}
	if hook.req.RequestID != want.RequestID || hook.req.Type != want.Type || hook.req.CallerID != want.CallerID ||
		hook.req.OnBehalf != want.OnBehalf || strings.Join(hook.req.References, ",") != strings.Join(want.References, ",") {
		t.Errorf("hook request = %+v; want %+v", hook.req, want)
	}

	for _, res := range []app.ResolveResult{app.ResolveOK, app.ResolveDenied, app.ResolveDenied} {
		hook.res = app.Resolution{Result: res}
		if res == app.ResolveOK {
			hook.res.Values = map[string]string{codeRef: "123456"}
		}
		rig.resolve(t, resolveBody(codeRef))
	}
	if got := rig.counts(t); got["ok"] != 1 || got["partial"] != 1 || got["denied"] != 2 || len(got) != 3 {
		t.Errorf("counts = %v; want ok 1, partial 1, denied 2", got)
	}
}

// TestResolveEmpty: nothing resolved is an empty values object, not null.
func TestResolveEmpty(t *testing.T) {
	t.Parallel()
	rig := newResolverRig(t, &fakeHook{res: app.Resolution{Result: app.ResolveDenied, Omitted: 1}})
	resp, body := rig.resolve(t, resolveBody(codeRef))
	if v, ok := body["values"].(map[string]any); resp.StatusCode != http.StatusOK || !ok || len(v) != 0 {
		t.Errorf("status %d, values %v; want 200 {}", resp.StatusCode, body["values"])
	}
}

// TestResolveRefuses: references outside the contract are 422, and the hook is not called.
func TestResolveRefuses(t *testing.T) {
	t.Parallel()
	eleven := make([]string, 11)
	for i := range eleven {
		eleven[i] = codeRef
	}
	for name, body := range map[string]string{
		"none":         resolveBody(),
		"eleven":       resolveBody(eleven...),
		"pattern":      resolveBody("auth1:password:0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7a8b"),
		"upper":        resolveBody("auth1:secret:0192F1C4-8D3A-7B2E-9F10-2C4D5E6F7A8B"),
		"no prefix":    resolveBody("secret:0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7a8b"),
		"no type":      `{"request_id": "x", "references": ["` + codeRef + `"]}`,
		"no request":   `{"type": "x", "references": ["` + codeRef + `"]}`,
		"no reference": `{"request_id": "x", "type": "x"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			hook := &fakeHook{res: app.Resolution{Result: app.ResolveOK}}
			rig := newResolverRig(t, hook)
			// The contract refuses these requests, so only the answer is checked, by hand.
			w := httptest.NewRecorder()
			rig.h.ServeHTTP(w, resolveRequest(body))
			var problem struct{ Code string }
			if err := json.Unmarshal(w.Body.Bytes(), &problem); err != nil || w.Code != http.StatusUnprocessableEntity ||
				problem.Code != "VALIDATION_FAILED" || w.Header().Get("Content-Type") != "application/problem+json" {
				t.Errorf("status %d %s; want 422 VALIDATION_FAILED", w.Code, w.Body)
			}
			if hook.req.RequestID != "" || hook.req.Type != "" {
				t.Errorf("hook called with %+v", hook.req)
			}
			if got := rig.counts(t); len(got) != 0 {
				t.Errorf("counted %v", got)
			}
		})
	}
}

// TestResolveUnavailable: a store failure is 503 and not counted.
func TestResolveUnavailable(t *testing.T) {
	t.Parallel()
	rig := newResolverRig(t, &fakeHook{err: &domain.Error{Code: domain.CodeUnavailable, Detail: "down"}})
	resp, body := rig.resolve(t, resolveBody(codeRef))
	if resp.StatusCode != http.StatusServiceUnavailable || body["code"] != "UNAVAILABLE" {
		t.Errorf("status %d %v; want 503 UNAVAILABLE", resp.StatusCode, body)
	}
	if got := rig.counts(t); len(got) != 0 {
		t.Errorf("counted %v", got)
	}
}

// TestResolveWithoutCounter: a hook mounted without a counter still answers; it counts nothing.
func TestResolveWithoutCounter(t *testing.T) {
	t.Parallel()
	hook := &fakeHook{res: app.Resolution{Values: map[string]string{codeRef: "123456"}, Resolved: 1, Result: app.ResolveOK}}
	rig := buildResolverRig(t, hook, false)
	resp, body := rig.resolve(t, resolveBody(codeRef))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d; want 200", resp.StatusCode)
	}
	if v := body["values"].(map[string]any); v[codeRef] != "123456" {
		t.Errorf("values = %v", v)
	}
}

// TestResolveWithoutResolver: with no resolver the operation stays unimplemented.
func TestResolveWithoutResolver(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	newResolverRig(t, nil).h.ServeHTTP(w, resolveRequest(resolveBody(codeRef)))
	if w.Code != http.StatusNotImplemented {
		t.Errorf("status %d; want 501", w.Code)
	}
}

// TestResolveWithoutCaller: mounted without the caller middleware, the hook resolves nothing for
// an unidentified caller.
func TestResolveWithoutCaller(t *testing.T) {
	t.Parallel()
	logger := slog.New(slog.DiscardHandler)
	hist, err := noop.NewMeterProvider().Meter("test").Float64Histogram("d")
	if err != nil {
		t.Fatal(err)
	}
	requests, err := noop.NewMeterProvider().Meter("test").Int64Counter("c")
	if err != nil {
		t.Fatal(err)
	}
	api, err := handlers.NewAPI(keySet{}, handlers.MetadataOptions{Issuer: "https://id.example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	hook := &fakeHook{res: app.Resolution{Values: map[string]string{codeRef: "123456"}, Result: app.ResolveOK}}
	api = api.WithResolver(hook, requests)
	ips, err := clientip.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	pw := problem.New(logger)
	h := server.NewRouter(server.Options{
		Logger: logger, Problems: pw, ClientIP: ips,
		TracerProvider: tracenoop.NewTracerProvider(), Propagator: propagation.TraceContext{},
		RequestDuration: hist, Health: health.New(logger), Routes: gen.Routes(api, pw),
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, resolveRequest(resolveBody(codeRef)))
	if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "123456") || hook.req.RequestID != "" {
		t.Errorf("status %d %s, hook called %v; want 401 without resolving", w.Code, w.Body, hook.req.RequestID != "")
	}
}

package handlers_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	tracenoop "go.opentelemetry.io/otel/trace/noop"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/http/clientip"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/handlers"
	"github.com/arafat-hasan/auth1/internal/http/health"
	"github.com/arafat-hasan/auth1/internal/http/middleware/caller"
	"github.com/arafat-hasan/auth1/internal/http/middleware/idempotency"
	"github.com/arafat-hasan/auth1/internal/http/problem"
	"github.com/arafat-hasan/auth1/internal/http/server"
	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

const ctlCaller = "spiffe://example.org/ns/support/sa/backoffice"

// fakeControl records each command and renders rec or refusal, as app.AccountControl does. fail is
// a failure of the write itself, which renders nothing.
type fakeControl struct {
	calls   int
	write   app.ServiceWrite
	status  app.SetStatus
	roles   app.SetRoles
	revoked uuid.UUID
	reset   uuid.UUID
	closed  uuid.UUID

	rec     app.DirectoryRecord
	refusal error
	fail    error
}

func (f *fakeControl) record(w app.ServiceWrite, render app.RenderRecord) (app.IdempotentResponse, error) {
	f.calls++
	f.write = w
	if f.fail != nil {
		return app.IdempotentResponse{}, f.fail
	}
	return render(f.rec, f.refusal)
}

func (f *fakeControl) SetStatus(_ context.Context, w app.ServiceWrite, cmd app.SetStatus, render app.RenderRecord) (app.IdempotentResponse, error) {
	f.status = cmd
	return f.record(w, render)
}

func (f *fakeControl) SetRoles(_ context.Context, w app.ServiceWrite, cmd app.SetRoles, render app.RenderRecord) (app.IdempotentResponse, error) {
	f.roles = cmd
	return f.record(w, render)
}

func (f *fakeControl) RevokeSessions(_ context.Context, w app.ServiceWrite, id uuid.UUID, render app.RenderEmpty) (app.IdempotentResponse, error) {
	f.revoked = id
	return f.record(w, func(_ app.DirectoryRecord, err error) (app.IdempotentResponse, error) { return render(err) })
}

func (f *fakeControl) ResetMFA(_ context.Context, w app.ServiceWrite, id uuid.UUID, render app.RenderEmpty) (app.IdempotentResponse, error) {
	f.reset = id
	return f.record(w, func(_ app.DirectoryRecord, err error) (app.IdempotentResponse, error) { return render(err) })
}

func (f *fakeControl) Close(_ context.Context, w app.ServiceWrite, id uuid.UUID, render app.RenderEmpty) (app.IdempotentResponse, error) {
	f.closed = id
	return f.record(w, func(_ app.DirectoryRecord, err error) (app.IdempotentResponse, error) { return render(err) })
}

// controlRig serves the API behind the caller and Idempotency-Key middlewares; ctlCaller also
// holds directory:read:identifiers.
func controlRig(t *testing.T, c handlers.AccountControl) http.Handler {
	t.Helper()
	return serviceRig(t, func(api *handlers.API, pw *problem.Writer) {
		if c != nil {
			api.WithAccountControl(c, pw)
		}
	})
}

// serviceRig is controlRig with the API set up by with.
func serviceRig(t *testing.T, with func(*handlers.API, *problem.Writer)) http.Handler {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	meter := noop.NewMeterProvider().Meter("test")
	hist, err := meter.Float64Histogram("d")
	if err != nil {
		t.Fatal(err)
	}
	denied, err := meter.Int64Counter("denied")
	if err != nil {
		t.Fatal(err)
	}
	api, err := handlers.NewAPI(keySet{}, handlers.MetadataOptions{Issuer: "https://id.example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pw := problem.New(logger)
	with(api, pw)
	callers, err := caller.New(caller.Options{
		Mode: caller.ModeMesh, Source: caller.SourceHeader, Header: "X-Forwarded-Client-Cert",
		Format: caller.FormatXFCC, TrustedSidecars: []string{"127.0.0.1/32"},
		Callers: map[string][]string{ctlCaller: {"accounts:status:write", "accounts:roles:write", "accounts:invite", "accounts:mfa:reset", "accounts:delete", "accounts:identifiers:write",
			"directory:read", "directory:read:identifiers"}},
		Problems: pw, Audit: okAudit{}, Denied: denied, Logger: logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := idempotency.New(idempotency.Options{Match: gen.IdempotentRoute(""), Problems: pw, MAC: plainMAC{}})
	if err != nil {
		t.Fatal(err)
	}
	ips, err := clientip.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return server.NewRouter(server.Options{
		Logger: logger, Problems: pw, ClientIP: ips,
		TracerProvider: tracenoop.NewTracerProvider(), Propagator: propagation.TraceContext{},
		RequestDuration: hist, Health: health.New(logger), Routes: gen.Routes(api, pw),
		APIMiddleware: []func(http.Handler) http.Handler{callers.Middleware, keys},
	})
}

func controlRequest(method, op, body string) *http.Request {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	path := "/v1/accounts/" + dirAcc1.String()
	if op != "" { // none: the account itself
		path += "/" + op
	}
	r := httptest.NewRequest(method, path, rd)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("X-Forwarded-Client-Cert", "Hash=abc;URI="+ctlCaller)
	r.Header.Set("Auth1-Actor", "staff:9")
	r.Header.Set("Idempotency-Key", "k-1")
	r.RemoteAddr = "127.0.0.1:41000"
	return r
}

// checkWrite checks who and which key the use case was given.
func (f *fakeControl) checkWrite(t *testing.T) {
	t.Helper()
	if f.calls != 1 || f.write.Caller.ID != ctlCaller || f.write.Caller.Actor != "staff:9" ||
		f.write.Request.Caller != "workload:"+ctlCaller || f.write.Request.Key != "k-1" || len(f.write.Request.Hash) != 32 {
		t.Errorf("%d calls; caller %q for %q, request caller %q; want the caller, its actor and its key",
			f.calls, f.write.Caller.ID, f.write.Caller.Actor, f.write.Request.Caller)
	}
}

var ctlRecord = app.DirectoryRecord{ID: dirAcc1, DisplayName: "Ada", Status: account.StatusSuspended, StatusReason: "abuse",
	Roles: []string{"user"}, Locale: "en", CreatedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Version: 7}

func TestSetAccountStatusHandler(t *testing.T) {
	t.Parallel()
	f := &fakeControl{rec: ctlRecord}
	resp := apitest.New(t).Serve(t, controlRig(t, f), controlRequest(http.MethodPut, "status",
		`{"status":"suspended","reason_code":"abuse","until":"2027-01-01T00:00:00Z","revoke_sessions":true}`))
	defer func() { _ = resp.Body.Close() }()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	f.checkWrite(t)
	until := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	want := app.SetStatus{AccountID: dirAcc1, RevokeSessions: true,
		Change: account.Change{To: account.StatusSuspended, ReasonCode: "abuse", Until: &until}}
	if diff := cmp.Diff(want, f.status); diff != "" {
		t.Errorf("command (-want +got):\n%s", diff)
	}
	if _, ok := body["identifiers"]; ok || resp.StatusCode != 200 || body["status"] != "suspended" || body["version"] != float64(7) {
		t.Errorf("%d %v, want the record without identifiers", resp.StatusCode, body)
	}
}

func TestSetAccountRolesHandler(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		body string
		want []string
	}{{`{"roles":["user","admin"]}`, []string{"user", "admin"}}, {`{"roles":[]}`, []string{}}} {
		f := &fakeControl{rec: ctlRecord}
		resp := apitest.New(t).Serve(t, controlRig(t, f), controlRequest(http.MethodPut, "roles", tc.body))
		_ = resp.Body.Close()
		f.checkWrite(t)
		if diff := cmp.Diff(app.SetRoles{AccountID: dirAcc1, Roles: tc.want}, f.roles); diff != "" || resp.StatusCode != 200 {
			t.Errorf("%s: %d, command (-want +got):\n%s", tc.body, resp.StatusCode, diff)
		}
	}
}

// TestEmptyAnswerHandlers: the operations without a body answer 204 with none.
func TestEmptyAnswerHandlers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		method, op string
		got        func(*fakeControl) uuid.UUID
	}{
		{http.MethodPost, "sessions/revoke", func(f *fakeControl) uuid.UUID { return f.revoked }},
		{http.MethodPost, "mfa/reset", func(f *fakeControl) uuid.UUID { return f.reset }},
		{http.MethodDelete, "", func(f *fakeControl) uuid.UUID { return f.closed }},
	} {
		f := &fakeControl{}
		resp := apitest.New(t).Serve(t, controlRig(t, f), controlRequest(tc.method, tc.op, ""))
		raw, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		f.checkWrite(t)
		if resp.StatusCode != 204 || len(raw) != 0 || tc.got(f) != dirAcc1 {
			t.Errorf("%s %q: %d %q for %s, want 204 with no body", tc.method, tc.op, resp.StatusCode, raw, tc.got(f))
		}
	}
}

// TestAccountControlRefusals: a refusal the use case renders, and a failure it returns, answer
// their problem on each operation.
func TestAccountControlRefusals(t *testing.T) {
	t.Parallel()
	v := apitest.New(t)
	for _, tc := range []struct {
		name   string
		f      fakeControl
		status int
		code   string
	}{
		{"not found", fakeControl{refusal: &domain.Error{Code: domain.CodeNotFound}}, 404, "NOT_FOUND"},
		{"reused key", fakeControl{fail: &domain.Error{Code: domain.CodeIdempotencyKeyReused}}, 422, "IDEMPOTENCY_KEY_REUSED"},
	} {
		for _, op := range []struct{ method, path, body string }{
			{http.MethodPut, "status", `{"status":"active"}`}, {http.MethodPut, "roles", `{"roles":["user"]}`},
			{http.MethodPost, "sessions/revoke", ""}, {http.MethodPost, "mfa/reset", ""}, {http.MethodDelete, "", ""},
		} {
			f := tc.f
			resp := v.Serve(t, controlRig(t, &f), controlRequest(op.method, op.path, op.body))
			var body struct{ Code string }
			_ = json.NewDecoder(resp.Body).Decode(&body)
			_ = resp.Body.Close()
			if resp.StatusCode != tc.status || body.Code != tc.code {
				t.Errorf("%s on %s: %d %s, want %d %s", tc.name, op.path, resp.StatusCode, body.Code, tc.status, tc.code)
			}
		}
	}
	w := httptest.NewRecorder()
	controlRig(t, &fakeControl{fail: errors.New("database gone")}).ServeHTTP(w, controlRequest(http.MethodPut, "status", `{"status":"active"}`))
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("a failure: %d, want 503", w.Code)
	}
}

// TestAccountControlShape: a body outside the contract is VALIDATION_FAILED on its field before the
// use case, so it uses no key; a missing roles is never read as an empty set.
func TestAccountControlShape(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ op, body, field, code string }{
		{"status", `{}`, "status", domain.FieldRequired},
		{"status", `{"status":null}`, "status", domain.FieldRequired},
		{"roles", `{}`, "roles", domain.FieldRequired},
		{"roles", `{"roles":null}`, "roles", domain.FieldRequired},
		{"roles", `null`, "roles", domain.FieldRequired},
		{"roles", `{"roles":["user","user"]}`, "roles", domain.FieldNotAllowed},
		{"roles", `{"roles":["Not A Role"]}`, "roles", domain.FieldNotAllowed},
	} {
		f := &fakeControl{}
		w := httptest.NewRecorder()
		controlRig(t, f).ServeHTTP(w, controlRequest(http.MethodPut, tc.op, tc.body))
		var body struct {
			Code   string
			Errors []struct{ Field, Code string }
		}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if w.Code != 422 || body.Code != "VALIDATION_FAILED" || len(body.Errors) != 1 ||
			body.Errors[0].Field != tc.field || body.Errors[0].Code != tc.code || f.calls != 0 {
			t.Errorf("%s %s: %d %s after %d calls, want 422 on %s (%s)", tc.op, tc.body, w.Code, w.Body, f.calls, tc.field, tc.code)
		}
	}
}

func TestAccountControlStub(t *testing.T) {
	t.Parallel()
	for _, r := range []*http.Request{controlRequest(http.MethodPost, "sessions/revoke", ""),
		controlRequest(http.MethodPost, "mfa/reset", ""), controlRequest(http.MethodDelete, "", "")} {
		w := httptest.NewRecorder()
		controlRig(t, nil).ServeHTTP(w, r)
		if w.Code != http.StatusNotImplemented {
			t.Errorf("%s: status %d, want 501", r.URL.Path, w.Code)
		}
	}
}

// plainMAC is an app.RequestMAC without a key, for tests that do not look at the hash.
type plainMAC struct{}

func (plainMAC) Request(request []byte) []byte {
	h := sha256.Sum256(request)
	return h[:]
}

package handlers_test

import (
	"context"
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
	"github.com/arafat-hasan/auth1/internal/http/problem"
	"github.com/arafat-hasan/auth1/internal/http/server"
	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

const dirReader = "spiffe://example.org/ns/support/sa/desk"

var (
	dirAcc1 = uuid.MustParse("0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7a01")
	dirAcc2 = uuid.MustParse("0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7a02")
)

// fakeDirectory records each call and answers with what it is given.
type fakeDirectory struct {
	caller  app.ServiceCaller
	ids     []uuid.UUID
	deleted bool
	idType  string
	value   string
	filter  app.ListFilter
	cursor  string
	limit   int

	batch app.DirectoryBatch
	recs  []app.DirectoryRecord
	page  app.DirectoryPage
	err   error
}

func (f *fakeDirectory) BatchGet(_ context.Context, c app.ServiceCaller, ids []uuid.UUID, includeDeleted bool) (app.DirectoryBatch, error) {
	f.caller, f.ids, f.deleted = c, ids, includeDeleted
	return f.batch, f.err
}

func (f *fakeDirectory) Search(_ context.Context, c app.ServiceCaller, idType, value string, includeDeleted bool) ([]app.DirectoryRecord, error) {
	f.caller, f.idType, f.value, f.deleted = c, idType, value, includeDeleted
	return f.recs, f.err
}

func (f *fakeDirectory) List(_ context.Context, c app.ServiceCaller, filter app.ListFilter, cursor string, limit int) (app.DirectoryPage, error) {
	f.caller, f.filter, f.cursor, f.limit = c, filter, cursor, limit
	return f.page, f.err
}

// directoryRig serves the API behind the caller middleware, with dirReader allowed directory:read
// and directory:read:identifiers from the loopback sidecar.
func directoryRig(t *testing.T, d handlers.Directory) http.Handler {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	hist, err := noop.NewMeterProvider().Meter("test").Float64Histogram("d")
	if err != nil {
		t.Fatal(err)
	}
	denied, err := noop.NewMeterProvider().Meter("test").Int64Counter("denied")
	if err != nil {
		t.Fatal(err)
	}
	api, err := handlers.NewAPI(keySet{}, handlers.MetadataOptions{Issuer: "https://id.example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d != nil {
		api = api.WithDirectory(d)
	}
	pw := problem.New(logger)
	callers, err := caller.New(caller.Options{
		Mode: caller.ModeMesh, Source: caller.SourceHeader, Header: "X-Forwarded-Client-Cert",
		Format: caller.FormatXFCC, TrustedSidecars: []string{"127.0.0.1/32"},
		Callers:  map[string][]string{dirReader: {"directory:read", "directory:read:identifiers"}},
		Problems: pw, Audit: okAudit{}, Denied: denied, Logger: logger,
	})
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
		APIMiddleware: []func(http.Handler) http.Handler{callers.Middleware},
	})
}

func directoryRequest(op, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/v1/directory/accounts/"+op, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Forwarded-Client-Cert", "Hash=abc;URI="+dirReader)
	r.Header.Set("Auth1-Actor", "staff:9")
	r.RemoteAddr = "127.0.0.1:41000"
	return r
}

// serveDirectory serves a request inside the contract, checks the exchange and returns the status
// and the decoded body.
func serveDirectory(t *testing.T, h http.Handler, op, body string) (int, map[string]any) {
	t.Helper()
	resp := apitest.New(t).Serve(t, h, directoryRequest(op, body))
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("body %s: %v", raw, err)
	}
	return resp.StatusCode, out
}

func TestDirectoryHandlersStub(t *testing.T) {
	t.Parallel()
	h := directoryRig(t, nil)
	for op, body := range map[string]string{
		"batch-get": `{"ids":["` + dirAcc1.String() + `"]}`,
		"search":    `{"identifier":{"type":"email","value":"a@example.com"}}`,
		"list":      `{}`,
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, directoryRequest(op, body))
		if w.Code != http.StatusNotImplemented {
			t.Errorf("%s: status %d, want 501", op, w.Code)
		}
	}
}

func TestDirectoryBodyChecks(t *testing.T) {
	t.Parallel()
	ids := func(n int) string {
		var s []string
		for i := range n {
			s = append(s, `"`+uuid.NewSHA1(uuid.Nil, []byte{byte(i)}).String()+`"`)
		}
		return `{"ids":[` + strings.Join(s, ",") + `]}`
	}
	long := strings.Repeat("a", 315) + "@x.io" // 320
	for _, tc := range []struct {
		name, op, body, field string
	}{
		{"no ids", "batch-get", `{"ids":[]}`, "ids"},
		{"ids missing", "batch-get", `{}`, "ids"},
		{"101 ids", "batch-get", ids(101), "ids"},
		{"repeated id", "batch-get", `{"ids":["` + dirAcc1.String() + `","` + dirAcc1.String() + `"]}`, "ids"},
		{"type pattern", "search", `{"identifier":{"type":"Email","value":"a@example.com"}}`, "identifier.type"},
		{"type empty", "search", `{"identifier":{"type":"","value":"a@example.com"}}`, "identifier.type"},
		{"value short", "search", `{"identifier":{"type":"email","value":"ab"}}`, "identifier.value"},
		{"value long", "search", `{"identifier":{"type":"email","value":"` + long + `a"}}`, "identifier.value"},
		{"unknown status", "list", `{"statuses":["gone"]}`, "statuses"},
		{"role pattern", "list", `{"roles":["Admin"]}`, "roles"},
		{"limit 0", "list", `{"limit":0}`, "limit"},
		{"limit 101", "list", `{"limit":101}`, "limit"},
		{"created_to before created_from", "list",
			`{"created_from":"2026-02-01T00:00:00Z","created_to":"2026-01-31T23:59:59Z"}`, "created_to"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := &fakeDirectory{}
			w := httptest.NewRecorder()
			directoryRig(t, d).ServeHTTP(w, directoryRequest(tc.op, tc.body))
			if w.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status %d %s; want 422", w.Code, w.Body)
			}
			var p struct {
				Code   string `json:"code"`
				Fields []struct {
					Field string `json:"field"`
				} `json:"errors"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil {
				t.Fatal(err)
			}
			if p.Code != "VALIDATION_FAILED" || len(p.Fields) == 0 || p.Fields[0].Field != tc.field {
				t.Errorf("problem %s; want VALIDATION_FAILED on %s", w.Body, tc.field)
			}
			if d.caller.ID != "" {
				t.Error("the directory was called")
			}
		})
	}
	// The boundaries themselves pass.
	for name, req := range map[string][2]string{
		"100 ids":   {"batch-get", ids(100)},
		"value 320": {"search", `{"identifier":{"type":"email","value":"` + long + `"}}`},
		"value 3":   {"search", `{"identifier":{"type":"email","value":"a@b"}}`},
		"limit 100": {"list", `{"limit":100}`},
		"same time": {"list", `{"created_from":"2026-02-01T00:00:00Z","created_to":"2026-02-01T00:00:00Z"}`},
	} {
		w := httptest.NewRecorder()
		directoryRig(t, &fakeDirectory{}).ServeHTTP(w, directoryRequest(req[0], req[1]))
		if w.Code != http.StatusOK {
			t.Errorf("%s: status %d %s; want 200", name, w.Code, w.Body)
		}
	}
}

func TestDirectoryHandlersPassCaller(t *testing.T) {
	t.Parallel()
	d := &fakeDirectory{}
	h := directoryRig(t, d)
	wantCaller := app.ServiceCaller{Kind: "workload", ID: dirReader,
		Scopes: []string{"directory:read", "directory:read:identifiers"}, Actor: "staff:9"}

	serveDirectory(t, h, "batch-get", `{"ids":["`+dirAcc2.String()+`","`+dirAcc1.String()+`"],"include_deleted":true}`)
	if diff := cmp.Diff(wantCaller, d.caller); diff != "" {
		t.Errorf("caller (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]uuid.UUID{dirAcc2, dirAcc1}, d.ids); diff != "" || !d.deleted {
		t.Errorf("ids %s deleted %t", diff, d.deleted)
	}

	d.caller = app.ServiceCaller{}
	serveDirectory(t, h, "search", `{"identifier":{"type":"phone","value":"+44 7400 123456"}}`)
	if d.caller.ID != dirReader || d.idType != "phone" || d.value != "+44 7400 123456" || d.deleted {
		t.Errorf("search got %+v %q %q %t", d.caller, d.idType, d.value, d.deleted)
	}

	serveDirectory(t, h, "list", `{"statuses":["active","banned"],"roles":["admin"],"created_from":"2026-01-01T00:00:00Z","cursor":"abc","include_deleted":true}`)
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	want := app.ListFilter{Statuses: []account.Status{account.StatusActive, account.StatusBanned}, Roles: []string{"admin"},
		CreatedFrom: &from, IncludeDeleted: true}
	if diff := cmp.Diff(want, d.filter); diff != "" {
		t.Errorf("filter (-want +got):\n%s", diff)
	}
	if d.cursor != "abc" || d.limit != 20 {
		t.Errorf("cursor %q limit %d; want abc and the default 20", d.cursor, d.limit)
	}
}

func TestDirectoryRecordMapping(t *testing.T) {
	t.Parallel()
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	until := created.Add(24 * time.Hour)
	verified := created.Add(time.Hour)
	withValues := app.DirectoryRecord{
		ID: dirAcc1, DisplayName: "Ada", Status: account.StatusSuspended, StatusReason: "abuse", StatusUntil: &until,
		Roles: []string{"user"}, Locale: "en", MFAEnrolled: true, CreatedAt: created, Version: 4,
		Identifiers: []app.DirectoryIdentifier{
			{Type: "email", Value: "ada@example.com", VerifiedAt: &verified}, {Type: "phone", Value: "+447400123456"},
		},
	}
	without := app.DirectoryRecord{ID: dirAcc2, DisplayName: "Bob", Status: account.StatusActive, Roles: []string{},
		Locale: "en", CreatedAt: created, Version: 1}
	d := &fakeDirectory{
		batch: app.DirectoryBatch{Accounts: []app.DirectoryRecord{withValues, without}, NotFound: []uuid.UUID{dirAcc2}},
		recs:  []app.DirectoryRecord{without},
		page:  app.DirectoryPage{Accounts: []app.DirectoryRecord{without}},
	}
	h := directoryRig(t, d)
	status, body := serveDirectory(t, h, "batch-get", `{"ids":["`+dirAcc1.String()+`"]}`)
	if status != http.StatusOK {
		t.Fatalf("status %d", status)
	}
	want := map[string]any{
		"accounts": []any{
			map[string]any{
				"account_id": dirAcc1.String(), "display_name": "Ada", "status": "suspended", "status_reason": "abuse",
				"status_until": until.Format(time.RFC3339), "roles": []any{"user"}, "locale": "en", "mfa_enrolled": true,
				"created_at": created.Format(time.RFC3339), "version": float64(4),
				"identifiers": []any{
					map[string]any{"type": "email", "value": "ada@example.com", "verified": true, "verified_at": verified.Format(time.RFC3339)},
					map[string]any{"type": "phone", "value": "+447400123456", "verified": false},
				},
			},
			map[string]any{
				"account_id": dirAcc2.String(), "display_name": "Bob", "status": "active", "roles": []any{},
				"locale": "en", "mfa_enrolled": false, "created_at": created.Format(time.RFC3339), "version": float64(1),
			},
		},
		"not_found": []any{dirAcc2.String()},
	}
	if diff := cmp.Diff(want, body); diff != "" {
		t.Errorf("batch body (-want +got):\n%s", diff)
	}
	if _, body := serveDirectory(t, h, "search", `{"identifier":{"type":"email","value":"bob@example.com"}}`); len(body["accounts"].([]any)) != 1 {
		t.Errorf("search body %v", body)
	}
	_, body = serveDirectory(t, h, "list", `{}`)
	if _, ok := body["next_cursor"]; ok {
		t.Errorf("next_cursor on the last page: %v", body)
	}
	d.page.NextCursor = "next"
	if _, body = serveDirectory(t, h, "list", `{}`); body["next_cursor"] != "next" {
		t.Errorf("next_cursor = %v, want next", body["next_cursor"])
	}
	d.recs = []app.DirectoryRecord{}
	if _, body = serveDirectory(t, h, "search", `{"identifier":{"type":"email","value":"bob@example.com"}}`); body["accounts"] == nil {
		t.Errorf("empty search answered %v, want accounts: []", body)
	}
}

func TestDirectoryErrorsGoToProblems(t *testing.T) {
	t.Parallel()
	d := &fakeDirectory{err: &domain.Error{Code: domain.CodeValidationFailed, Detail: "bad cursor",
		Fields: []domain.FieldError{{Field: "cursor", Code: domain.FieldNotAllowed}}}}
	status, body := serveDirectory(t, directoryRig(t, d), "list", `{"cursor":"x"}`)
	if status != http.StatusUnprocessableEntity || body["code"] != "VALIDATION_FAILED" {
		t.Errorf("status %d body %v", status, body)
	}
}

func TestDirectoryNoCaller(t *testing.T) {
	t.Parallel()
	d := &fakeDirectory{}
	api, err := handlers.NewAPI(keySet{}, handlers.MetadataOptions{Issuer: "https://id.example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	api = api.WithDirectory(d)
	_, err = api.BatchGetAccounts(context.Background(), gen.BatchGetAccountsRequestObject{
		Body: &gen.BatchGetRequest{Ids: []uuid.UUID{dirAcc1}},
	})
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != domain.CodeTokenInvalid {
		t.Fatalf("err = %v, want TOKEN_INVALID", err)
	}
	if d.caller.ID != "" {
		t.Error("the directory was called")
	}
}

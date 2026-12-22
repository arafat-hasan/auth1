package handlers_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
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
	"github.com/arafat-hasan/auth1/internal/http/middleware/bearer"
	"github.com/arafat-hasan/auth1/internal/http/middleware/browser"
	"github.com/arafat-hasan/auth1/internal/http/problem"
	"github.com/arafat-hasan/auth1/internal/http/server"
	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

var (
	meAccount = uuid.MustParse("0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7b01")
	meSession = uuid.MustParse("0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7b02")
	mePrinc   = bearer.Principal{AccountID: meAccount, SessionID: meSession, ClientID: "web"}
)

// fakeMe records the session it was called with and answers with what it is given.
type fakeMe struct {
	mu       sync.Mutex
	cur      app.CurrentSession
	profile  app.Profile
	sessions []app.SessionView
	update   *app.UpdateProfile
	err      error
}

func (f *fakeMe) Update(_ context.Context, cur app.CurrentSession, cmd app.UpdateProfile) (app.Profile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cur, f.update = cur, &cmd
	return f.profile, f.err
}

func (f *fakeMe) updated() *app.UpdateProfile {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.update
}

func (f *fakeMe) Get(_ context.Context, cur app.CurrentSession) (app.Profile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cur = cur
	return f.profile, f.err
}

func (f *fakeMe) Sessions(_ context.Context, cur app.CurrentSession) ([]app.SessionView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cur = cur
	return f.sessions, f.err
}

func (f *fakeMe) called() app.CurrentSession {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cur
}

// meRig serves the API with the principal p in every request's context (none when nil), as the
// bearer middleware would put it; edit mounts the use cases.
func meRig(t *testing.T, p *bearer.Principal, edit func(*handlers.API)) http.Handler {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	hist, err := noop.NewMeterProvider().Meter("test").Float64Histogram("d")
	if err != nil {
		t.Fatal(err)
	}
	api, err := handlers.NewAPI(keySet{}, handlers.MetadataOptions{Issuer: "https://id.example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(api)
	}
	pw := problem.New(logger)
	ips, err := clientip.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	web, err := browser.New(browser.Options{Origins: []string{"https://web.example.com"}, Match: gen.Match(""), Problems: pw})
	if err != nil {
		t.Fatal(err)
	}
	principal := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if p != nil {
				r = r.WithContext(bearer.With(r.Context(), *p))
			}
			next.ServeHTTP(w, r)
		})
	}
	return server.NewRouter(server.Options{
		Logger: logger, Problems: pw, ClientIP: ips,
		TracerProvider: tracenoop.NewTracerProvider(), Propagator: propagation.TraceContext{},
		RequestDuration: hist, Health: health.New(logger), Routes: gen.Routes(api, pw),
		APIMiddleware: []func(http.Handler) http.Handler{web.Guard, principal},
	})
}

// meCall serves method path with body (none when empty) and a bearer header, checks the exchange
// against the contract, and returns the status, the headers and the decoded body.
func meCall(t *testing.T, h http.Handler, method, path, body string, headers ...string) (int, http.Header, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, path, rd)
	r.Header.Set("Authorization", "Bearer x.y.z")
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, hd := range headers {
		k, v, _ := strings.Cut(hd, ": ")
		r.Header.Add(k, v)
	}
	resp := apitest.New(t).Serve(t, h, r)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("body %s: %v", raw, err)
		}
	}
	return resp.StatusCode, resp.Header, out
}

func TestGetMe(t *testing.T) {
	t.Parallel()
	verified := time.Date(2026, 11, 2, 9, 30, 0, 0, time.UTC)
	until := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	me := &fakeMe{profile: app.Profile{
		AccountID: meAccount, DisplayName: "Ada", Status: account.StatusSuspended, StatusUntil: &until,
		Roles: []string{}, Locale: "en-GB", RecoveryCodesRemaining: 3,
		Identifiers: []app.MaskedIdentifier{{Type: "email", Masked: "a•••@example.org", Verified: true, VerifiedAt: &verified},
			{Type: "phone", Masked: "••••••••0100"}},
	}}
	p := mePrinc
	p.Restricted = true
	h := meRig(t, &p, func(a *handlers.API) { a.WithMe(me) })
	status, _, body := meCall(t, h, http.MethodGet, "/v1/me", "")
	if status != http.StatusOK {
		t.Fatalf("status %d: %v", status, body)
	}
	want := map[string]any{
		"account_id": meAccount.String(), "display_name": "Ada", "status": "suspended",
		"status_until": "2027-01-02T00:00:00Z", "roles": []any{}, "locale": "en-GB",
		"mfa_enrolled": false, "recovery_codes_remaining": float64(3),
		"identifiers": []any{
			map[string]any{"type": "email", "masked": "a•••@example.org", "verified": true, "verified_at": "2026-11-02T09:30:00Z"},
			map[string]any{"type": "phone", "masked": "••••••••0100", "verified": false},
		},
	}
	if diff := cmp.Diff(want, body); diff != "" {
		t.Errorf("body (-want +got):\n%s", diff)
	}
	if got, want := me.called(), (app.CurrentSession{AccountID: meAccount, SessionID: meSession, ClientID: "web", Restricted: true}); got != want {
		t.Errorf("called with %+v, want %+v", got, want)
	}
}

func TestListMySessions(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	other := uuid.MustParse("0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7b03")
	me := &fakeMe{sessions: []app.SessionView{
		{ID: other, ClientID: "native", CreatedAt: at, LastUsedAt: at.Add(time.Hour)},
		{ID: meSession, ClientID: "web", CreatedAt: at, LastUsedAt: at, UserAgent: "Mozilla/5.0", Current: true},
	}}
	h := meRig(t, &mePrinc, func(a *handlers.API) { a.WithMe(me) })
	status, _, body := meCall(t, h, http.MethodGet, "/v1/me/sessions", "")
	if status != http.StatusOK {
		t.Fatalf("status %d: %v", status, body)
	}
	want := map[string]any{"sessions": []any{
		map[string]any{"session_id": other.String(), "client_id": "native", "created_at": "2026-12-01T08:00:00Z",
			"last_used_at": "2026-12-01T09:00:00Z", "current": false},
		map[string]any{"session_id": meSession.String(), "client_id": "web", "created_at": "2026-12-01T08:00:00Z",
			"last_used_at": "2026-12-01T08:00:00Z", "user_agent": "Mozilla/5.0", "current": true},
	}}
	if diff := cmp.Diff(want, body); diff != "" {
		t.Errorf("body (-want +got):\n%s", diff)
	}
}

// TestMeHandlersWithoutPrincipal: a bearer handler reached without a principal answers 401
// TOKEN_INVALID; without the use case it answers 501.
func TestMeHandlersWithoutPrincipal(t *testing.T) {
	t.Parallel()
	h := meRig(t, nil, func(a *handlers.API) { a.WithMe(&fakeMe{}) })
	for _, path := range []string{"/v1/me", "/v1/me/sessions"} {
		if status, _, body := meCall(t, h, http.MethodGet, path, ""); status != http.StatusUnauthorized || body["code"] != "TOKEN_INVALID" {
			t.Errorf("%s without a principal: %d %v", path, status, body)
		}
	}
	stub := meRig(t, &mePrinc, nil)
	for _, path := range []string{"/v1/me", "/v1/me/sessions"} {
		w := httptest.NewRecorder()
		stub.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusNotImplemented {
			t.Errorf("%s without the use case: %d, want 501", path, w.Code)
		}
	}
}

func TestUpdateMe(t *testing.T) {
	t.Parallel()
	me := &fakeMe{profile: app.Profile{AccountID: meAccount, DisplayName: "Grace", Status: account.StatusActive,
		Roles: []string{"member"}, Locale: "fr", Identifiers: []app.MaskedIdentifier{}}}
	h := meRig(t, &mePrinc, func(a *handlers.API) { a.WithMe(me) })
	status, _, body := meCall(t, h, http.MethodPatch, "/v1/me", `{"display_name":"Grace","locale":"fr"}`, "Origin: "+webOrigin)
	if status != http.StatusOK || body["display_name"] != "Grace" || body["locale"] != "fr" {
		t.Fatalf("status %d: %v", status, body)
	}
	got := me.updated()
	if got == nil || got.DisplayName == nil || *got.DisplayName != "Grace" || got.Locale == nil || *got.Locale != "fr" {
		t.Fatalf("Update called with %v", got)
	}
	if got.Meta.Origin != webOrigin {
		t.Errorf("Update called with Origin %q, want %q: the use case checks it against the client's own", got.Meta.Origin, webOrigin)
	}
	if me.called() != (app.CurrentSession{AccountID: meAccount, SessionID: meSession, ClientID: "web"}) {
		t.Errorf("called with %+v", me.called())
	}

	// One field alone leaves the other nil.
	me2 := &fakeMe{profile: me.profile}
	h2 := meRig(t, &mePrinc, func(a *handlers.API) { a.WithMe(me2) })
	if status, _, body := meCall(t, h2, http.MethodPatch, "/v1/me", `{"locale":"en-GB"}`); status != http.StatusOK {
		t.Fatalf("locale alone: %d %v", status, body)
	}
	if got := me2.updated(); got == nil || got.DisplayName != nil || got.Locale == nil || *got.Locale != "en-GB" {
		t.Errorf("locale alone: Update called with %v", got)
	}
}

// TestUpdateMeBodyChecks: a body outside MeUpdate is 422 and the use case is not called.
func TestUpdateMeBodyChecks(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"empty object":       `{}`,
		"only unknown":       `{"nickname":"x"}`,
		"empty name":         `{"display_name":""}`,
		"name of 101":        `{"display_name":"` + strings.Repeat("é", 101) + `"}`,
		"locale pattern":     `{"locale":"EN"}`,
		"locale empty":       `{"locale":""}`,
		"name null":          `{"display_name":null}`,
		"locale with spaces": `{"locale":"en GB"}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			me := &fakeMe{}
			h := meRig(t, &mePrinc, func(a *handlers.API) { a.WithMe(me) })
			r := httptest.NewRequest(http.MethodPatch, "/v1/me", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "VALIDATION_FAILED") {
				t.Errorf("status %d %s; want 422 VALIDATION_FAILED", w.Code, w.Body)
			}
			if me.updated() != nil {
				t.Error("the use case was called")
			}
		})
	}
	// The boundaries pass: 100 code points, a three-letter language with a region.
	me := &fakeMe{profile: app.Profile{AccountID: meAccount, Status: account.StatusActive, Roles: []string{}, Identifiers: []app.MaskedIdentifier{}, Locale: "en"}}
	h := meRig(t, &mePrinc, func(a *handlers.API) { a.WithMe(me) })
	for _, body := range []string{`{"display_name":"` + strings.Repeat("é", 100) + `"}`, `{"locale":"ast-ES"}`} {
		if status, _, out := meCall(t, h, http.MethodPatch, "/v1/me", body); status != http.StatusOK {
			t.Errorf("%s: %d %v", body, status, out)
		}
	}
}

// webOrigin is the one origin meRig's Guard allows.
const webOrigin = "https://web.example.com"

// fakeMySessions records each call and answers err.
type fakeMySessions struct {
	mu      sync.Mutex
	calls   []string
	cur     app.CurrentSession
	id      uuid.UUID
	meta    app.RequestMeta
	signOut *app.SignOutCommand
	err     error
}

func (f *fakeMySessions) SignOut(_ context.Context, cmd app.SignOutCommand) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls, f.signOut = append(f.calls, "sign-out"), &cmd
	return f.err
}

func (f *fakeMySessions) signedOut() *app.SignOutCommand {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.signOut
}

func (f *fakeMySessions) RevokeOne(_ context.Context, cur app.CurrentSession, id uuid.UUID, meta app.RequestMeta) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls, f.cur, f.id, f.meta = append(f.calls, "one"), cur, id, meta
	return f.err
}

func (f *fakeMySessions) RevokeOthers(_ context.Context, cur app.CurrentSession, meta app.RequestMeta) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls, f.cur, f.meta = append(f.calls, "others"), cur, meta
	return 2, f.err
}

// origin returns the Origin of the last revocation's RequestMeta.
func (f *fakeMySessions) origin() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.meta.Origin
}

func (f *fakeMySessions) seen() ([]string, app.CurrentSession, uuid.UUID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls), f.cur, f.id
}

func TestRevokeMySessions(t *testing.T) {
	t.Parallel()
	other := uuid.MustParse("0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7b03")
	want := app.CurrentSession{AccountID: meAccount, SessionID: meSession, ClientID: "web"}

	my := &fakeMySessions{}
	h := meRig(t, &mePrinc, func(a *handlers.API) { a.WithMySessions(my) })
	if status, _, body := meCall(t, h, http.MethodDelete, "/v1/me/sessions/"+other.String(), "", "Origin: "+webOrigin); status != http.StatusNoContent {
		t.Fatalf("revoke one: %d %v", status, body)
	}
	if calls, cur, id := my.seen(); !slices.Equal(calls, []string{"one"}) || cur != want || id != other {
		t.Errorf("revoke one: calls %v with %+v, %s", calls, cur, id)
	}
	if got := my.origin(); got != webOrigin {
		t.Errorf("revoke one: Origin %q, want %q", got, webOrigin)
	}
	if status, _, body := meCall(t, h, http.MethodDelete, "/v1/me/sessions", "", "Origin: "+webOrigin); status != http.StatusNoContent {
		t.Fatalf("revoke others: %d %v", status, body)
	}
	if calls, cur, _ := my.seen(); !slices.Equal(calls, []string{"one", "others"}) || cur != want {
		t.Errorf("revoke others: calls %v with %+v", calls, cur)
	}
	if got := my.origin(); got != webOrigin {
		t.Errorf("revoke others: Origin %q, want %q", got, webOrigin)
	}

	// A refusal passes through.
	gone := &fakeMySessions{err: &domain.Error{Code: domain.CodeNotFound, Detail: "No such session."}}
	h = meRig(t, &mePrinc, func(a *handlers.API) { a.WithMySessions(gone) })
	if status, _, body := meCall(t, h, http.MethodDelete, "/v1/me/sessions/"+other.String(), ""); status != http.StatusNotFound || body["code"] != "NOT_FOUND" {
		t.Errorf("not found: %d %v", status, body)
	}

	// Without a principal: TOKEN_INVALID, nothing called.
	none := &fakeMySessions{}
	h = meRig(t, nil, func(a *handlers.API) { a.WithMySessions(none) })
	for _, path := range []string{"/v1/me/sessions/" + other.String(), "/v1/me/sessions"} {
		if status, _, body := meCall(t, h, http.MethodDelete, path, ""); status != http.StatusUnauthorized || body["code"] != "TOKEN_INVALID" {
			t.Errorf("%s without a principal: %d %v", path, status, body)
		}
	}
	if calls, _, _ := none.seen(); len(calls) != 0 {
		t.Errorf("calls without a principal: %v", calls)
	}
}

// TestSignOutHandler: the access token's session wins; the cookie goes to the use case otherwise;
// a request with the cookie has it cleared on a 204 and on a final refusal, but kept on a 503 or
// 429, after which the client retries; one without it never.
func TestSignOutHandler(t *testing.T) {
	t.Parallel()
	const cookie = browser.CookieName + "=rt-value"
	cleared := func(h http.Header) bool {
		for _, c := range h.Values("Set-Cookie") {
			if strings.HasPrefix(c, browser.CookieName+"=;") && strings.Contains(c, "Max-Age=0") {
				return true
			}
		}
		return false
	}
	sessionInvalid := &domain.Error{Code: domain.CodeSessionInvalid, Detail: "No session."}
	originRefused := &domain.Error{Code: domain.CodeOriginNotAllowed, Detail: "Refused."}
	unavailable := &domain.Error{Code: domain.CodeUnavailable, Detail: "Try later."}
	limited := &domain.Error{Code: domain.CodeRateLimited, Detail: "Slow down.", RetryAfter: 1}
	for _, tc := range []struct {
		name        string
		principal   *bearer.Principal
		headers     []string
		err         error
		status      int
		wantCurrent bool
		wantCookie  string
		wantCleared bool
	}{
		{"bearer", &mePrinc, nil, nil, http.StatusNoContent, true, "", false},
		{"bearer with cookie", &mePrinc, []string{"Cookie: " + cookie, "Origin: https://web.example.com"}, nil, http.StatusNoContent, true, "rt-value", true},
		{"cookie", nil, []string{"Cookie: " + cookie, "Origin: https://web.example.com"}, nil, http.StatusNoContent, false, "rt-value", true},
		{"cookie refused", nil, []string{"Cookie: " + cookie, "Origin: https://web.example.com"}, sessionInvalid, http.StatusUnauthorized, false, "rt-value", true},
		{"cookie origin refused", nil, []string{"Cookie: " + cookie, "Origin: https://web.example.com"}, originRefused, http.StatusForbidden, false, "rt-value", true},
		{"cookie unavailable", nil, []string{"Cookie: " + cookie, "Origin: https://web.example.com"}, unavailable, http.StatusServiceUnavailable, false, "rt-value", false},
		{"cookie store failure", nil, []string{"Cookie: " + cookie, "Origin: https://web.example.com"}, errors.New("connection refused"), http.StatusServiceUnavailable, false, "rt-value", false},
		{"cookie rate limited", nil, []string{"Cookie: " + cookie, "Origin: https://web.example.com"}, limited, http.StatusTooManyRequests, false, "rt-value", false},
		{"nothing", nil, nil, sessionInvalid, http.StatusUnauthorized, false, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			my := &fakeMySessions{err: tc.err}
			h := meRig(t, tc.principal, func(a *handlers.API) { a.WithMySessions(my) })
			status, hdr, body := meCall(t, h, http.MethodDelete, "/v1/sessions/current", "", tc.headers...)
			if status != tc.status {
				t.Fatalf("status %d %v, want %d", status, body, tc.status)
			}
			if got := cleared(hdr); got != tc.wantCleared {
				t.Errorf("cookie cleared %t, want %t (Set-Cookie %q)", got, tc.wantCleared, hdr.Values("Set-Cookie"))
			}
			cmd := my.signedOut()
			if cmd == nil {
				t.Fatal("the use case was not called")
			}
			if (cmd.Current != nil) != tc.wantCurrent || string(cmd.Cookie) != tc.wantCookie {
				t.Errorf("command: current %v, cookie %q", cmd.Current, cmd.Cookie)
			}
			if tc.wantCurrent && *cmd.Current != (app.CurrentSession{AccountID: meAccount, SessionID: meSession, ClientID: "web"}) {
				t.Errorf("current %+v", *cmd.Current)
			}
			if tc.headers != nil && cmd.Meta.Origin != "https://web.example.com" {
				t.Errorf("origin %q", cmd.Meta.Origin)
			}
		})
	}
}

package bearer_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/app/tokens"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/bearer"
	"github.com/arafat-hasan/auth1/internal/http/middleware/browser"
	"github.com/arafat-hasan/auth1/internal/http/problem"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
)

const (
	issuer   = "https://auth.example.test"
	audience = "https://api.example.test"
	clientID = "web"
)

// states is a map-backed app.IntrospectionStore; err fails every read.
type states struct {
	mu  sync.Mutex
	m   map[uuid.UUID]app.IntrospectedSession
	err error
}

func (s *states) IntrospectSession(_ context.Context, id uuid.UUID) (app.IntrospectedSession, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return app.IntrospectedSession{}, false, s.err
	}
	st, ok := s.m[id]
	return st, ok, nil
}

func (s *states) set(id uuid.UUID, st app.IntrospectedSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[id] = st
}

// validator answers every token with err.
type validator struct{ err error }

func (v validator) Validate(string) (tokens.Claims, error) { return tokens.Claims{}, v.err }

// rig is a Chi router serving every operation of the contract behind the middleware; each
// handler records the principal it finds.
type rig struct {
	h      http.Handler
	keys   *fakes.Keys
	clock  *fakes.Clock
	ids    *fakes.IDs
	states *states
	logs   *bytes.Buffer

	mu        sync.Mutex
	reached   bool
	principal bearer.Principal
	found     bool
}

func newRig(t *testing.T, edit func(*bearer.Options)) *rig {
	t.Helper()
	rg := &rig{keys: fakes.NewKeys(), clock: fakes.NewClock(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)),
		ids: fakes.NewIDs(), states: &states{m: map[uuid.UUID]app.IntrospectedSession{}}, logs: &bytes.Buffer{}}
	logger := slog.New(slog.NewJSONHandler(rg.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	v, err := tokens.NewValidator(tokens.Config{Issuer: issuer, AccessTTL: 15 * time.Minute,
		ClientAudiences: []string{audience}, ServiceAudience: "https://services.example.test", ServiceTTL: 5 * time.Minute},
		rg.keys, rg.clock)
	if err != nil {
		t.Fatal(err)
	}
	o := bearer.Options{Match: gen.Match(""), Tokens: v, Sessions: rg.states, Problems: problem.New(logger),
		Logger: logger}
	if edit != nil {
		edit(&o)
	}
	m, err := bearer.New(o)
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Use(m.Handler)
	record := func(w http.ResponseWriter, req *http.Request) {
		rg.mu.Lock()
		rg.reached = true
		rg.principal, rg.found = bearer.From(req.Context())
		rg.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}
	for _, op := range gen.Operations {
		r.Method(op.Method, op.Path, http.HandlerFunc(record))
	}
	rg.h = r
	return rg
}

// session is a live session of an account, with a token for it.
type session struct {
	account, id uuid.UUID
	token       string
}

// session returns a live session of an account in status, with its token: the client's audience
// for an active account, the self audience for a restricted one.
func (rg *rig) session(t *testing.T, status account.Status) session {
	t.Helper()
	s := session{account: rg.ids.New(), id: rg.ids.New()}
	s.token = rg.issue(t, s, status, audience)
	rg.states.set(s.id, app.IntrospectedSession{AccountID: s.account, ClientID: clientID, Live: true, Status: status})
	return s
}

func (rg *rig) issue(t *testing.T, s session, status account.Status, aud string) string {
	t.Helper()
	iss, err := tokens.NewIssuer(tokens.Config{Issuer: issuer, AccessTTL: 15 * time.Minute}, rg.keys, rg.clock, rg.ids)
	if err != nil {
		t.Fatal(err)
	}
	a, err := iss.IssueAccess(tokens.Session{ID: s.id, ClientID: clientID, AMR: []string{"pwd"}, AuthTime: rg.clock.Now()},
		tokens.Account{ID: s.account, Status: status, Roles: []string{"user"}},
		tokens.Client{ID: clientID, Audience: aud, AllowedRoles: []string{"user"}})
	if err != nil {
		t.Fatal(err)
	}
	return a.Token
}

// call sends method path with headers ("Name: value" each) and returns the response.
func (rg *rig) call(t *testing.T, method, path string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	rg.mu.Lock()
	rg.reached, rg.principal, rg.found = false, bearer.Principal{}, false
	rg.mu.Unlock()
	req := httptest.NewRequest(method, path, nil)
	for _, h := range headers {
		k, v, _ := strings.Cut(h, ": ")
		req.Header.Add(k, v)
	}
	w := httptest.NewRecorder()
	rg.h.ServeHTTP(w, req)
	return w
}

func (rg *rig) wasReached() (bool, bearer.Principal, bool) {
	rg.mu.Lock()
	defer rg.mu.Unlock()
	return rg.reached, rg.principal, rg.found
}

// problemCode returns the problem code of resp, failing t unless its status is want.
func problemCode(t *testing.T, resp *httptest.ResponseRecorder, want int) string {
	t.Helper()
	if resp.Code != want {
		t.Fatalf("status %d, want %d (body %s)", resp.Code, want, resp.Body)
	}
	var b struct{ Code string }
	_ = json.NewDecoder(resp.Body).Decode(&b)
	return b.Code
}

const invalidChallenge = `Bearer error="invalid_token"`

// TestBearerRefusals: a missing or unusable credential on a bearer operation is 401
// TOKEN_INVALID with RFC 6750's WWW-Authenticate, never 500, and the handler is not reached.
func TestBearerRefusals(t *testing.T) {
	t.Parallel()
	rg := newRig(t, nil)
	good := rg.session(t, account.StatusActive)

	foreign := rg.issue(t, session{account: good.account, id: good.id}, account.StatusActive, "https://elsewhere.example.test")
	svcIss, err := tokens.NewIssuer(tokens.Config{Issuer: issuer, AccessTTL: 15 * time.Minute,
		ServiceAudience: "https://services.example.test", ServiceTTL: 5 * time.Minute}, rg.keys, rg.clock, rg.ids)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := svcIss.IssueService("reports", []string{"tokens:introspect"})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		headers []string
		www     string
	}{
		{"no header", nil, "Bearer"},
		{"basic", []string{"Authorization: Basic dXNlcjpwYXNz"}, invalidChallenge},
		{"bearer without token", []string{"Authorization: Bearer"}, invalidChallenge},
		{"bearer and a space", []string{"Authorization: Bearer "}, invalidChallenge},
		{"two headers", []string{"Authorization: Bearer " + good.token, "Authorization: Bearer " + good.token}, invalidChallenge},
		{"garbage", []string{"Authorization: Bearer not.a.jwt"}, invalidChallenge},
		{"over 8 KiB", []string{"Authorization: Bearer " + strings.Repeat("a", 9000)}, invalidChallenge},
		{"foreign audience", []string{"Authorization: Bearer " + foreign}, invalidChallenge},
		{"service token", []string{"Authorization: Bearer " + svc.Token}, invalidChallenge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := rg.call(t, http.MethodGet, "/v1/me", tt.headers...)
			if c := problemCode(t, resp, http.StatusUnauthorized); c != "TOKEN_INVALID" {
				t.Errorf("code %q, want TOKEN_INVALID", c)
			}
			if got := resp.Header().Get("WWW-Authenticate"); got != tt.www {
				t.Errorf("WWW-Authenticate %q, want %q", got, tt.www)
			}
			if reached, _, _ := rg.wasReached(); reached {
				t.Error("the handler was reached")
			}
		})
	}

	// The scheme is case-insensitive (RFC 7235 §2.1).
	if resp := rg.call(t, http.MethodGet, "/v1/me", "Authorization: bearer "+good.token); resp.Code != http.StatusNoContent {
		t.Errorf("lower-case bearer: status %d, want 204", resp.Code)
	}
}

// TestBearerTimes: a token past exp and the 30 s leeway, or before nbf less the leeway, is
// refused.
func TestBearerTimes(t *testing.T) {
	t.Parallel()
	for name, shift := range map[string]time.Duration{"expired": 16 * time.Minute, "not yet valid": -2 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rg := newRig(t, nil)
			s := rg.session(t, account.StatusActive)
			rg.clock.Set(rg.clock.Now().Add(shift))
			resp := rg.call(t, http.MethodGet, "/v1/me", "Authorization: Bearer "+s.token)
			if c := problemCode(t, resp, http.StatusUnauthorized); c != "TOKEN_INVALID" {
				t.Errorf("code %q", c)
			}
		})
	}
}

// TestBearerUnknownKey: a token whose kid is no longer published is refused.
func TestBearerUnknownKey(t *testing.T) {
	t.Parallel()
	rg := newRig(t, nil)
	s := rg.session(t, account.StatusActive)
	rsa, ec := rg.keys.Kids()
	rg.keys.Unpublish(rsa)
	rg.keys.Unpublish(ec)
	if c := problemCode(t, rg.call(t, http.MethodGet, "/v1/me", "Authorization: Bearer "+s.token), http.StatusUnauthorized); c != "TOKEN_INVALID" {
		t.Errorf("code %q", c)
	}
}

// TestBearerPrincipal: a valid token reaches the handler with its account, session, client and
// restriction in the context.
func TestBearerPrincipal(t *testing.T) {
	t.Parallel()
	rg := newRig(t, nil)
	s := rg.session(t, account.StatusActive)
	if resp := rg.call(t, http.MethodGet, "/v1/me", "Authorization: Bearer "+s.token); resp.Code != http.StatusNoContent {
		t.Fatalf("status %d: %s", resp.Code, resp.Body)
	}
	reached, p, found := rg.wasReached()
	want := bearer.Principal{AccountID: s.account, SessionID: s.id, ClientID: clientID}
	if !reached || !found || p != want {
		t.Errorf("reached %v, principal %#v (found %v), want %#v", reached, p, found, want)
	}
}

// TestBearerSignOutWithoutHeader: signOut also accepts the refresh cookie, so a request without
// Authorization reaches its handler, without a principal.
func TestBearerSignOutWithoutHeader(t *testing.T) {
	t.Parallel()
	rg := newRig(t, nil)
	if resp := rg.call(t, http.MethodDelete, "/v1/sessions/current"); resp.Code != http.StatusNoContent {
		t.Fatalf("status %d: %s", resp.Code, resp.Body)
	}
	if reached, _, found := rg.wasReached(); !reached || found {
		t.Errorf("reached %v, principal found %v; want reached without one", reached, found)
	}
}

// TestBearerSessionState: the token's session must exist, be live and be its subject's and
// client's, and the account able to hold a token (app.TokenSession, TDD-04 §1); a failed read is
// 503.
func TestBearerSessionState(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		edit   func(st *app.IntrospectedSession)
		forget bool
	}{
		{name: "revoked or expired", edit: func(st *app.IntrospectedSession) { st.Live = false }},
		{name: "another account's", edit: func(st *app.IntrospectedSession) { st.AccountID = uuid.New() }},
		{name: "another client's", edit: func(st *app.IntrospectedSession) { st.ClientID = "other" }},
		{name: "account deleted", edit: func(st *app.IntrospectedSession) { st.Status = account.StatusDeleted }},
		{name: "account pending", edit: func(st *app.IntrospectedSession) { st.Status = account.StatusPending }},
		{name: "unknown", forget: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rg := newRig(t, nil)
			s := rg.session(t, account.StatusActive)
			rg.states.mu.Lock()
			if tt.forget {
				delete(rg.states.m, s.id)
			} else {
				st := rg.states.m[s.id]
				tt.edit(&st)
				rg.states.m[s.id] = st
			}
			rg.states.mu.Unlock()
			resp := rg.call(t, http.MethodGet, "/v1/me", "Authorization: Bearer "+s.token)
			if c := problemCode(t, resp, http.StatusUnauthorized); c != "TOKEN_INVALID" {
				t.Errorf("code %q", c)
			}
			if got := resp.Header().Get("WWW-Authenticate"); got != invalidChallenge {
				t.Errorf("WWW-Authenticate %q", got)
			}
		})
	}

	t.Run("store failure", func(t *testing.T) {
		t.Parallel()
		rg := newRig(t, nil)
		s := rg.session(t, account.StatusActive)
		rg.states.err = errors.New("connection refused")
		resp := rg.call(t, http.MethodGet, "/v1/me", "Authorization: Bearer "+s.token)
		if c := problemCode(t, resp, http.StatusServiceUnavailable); c != "UNAVAILABLE" || resp.Header().Get("Retry-After") != "1" {
			t.Errorf("code %q, Retry-After %q; want UNAVAILABLE, retry after 1", c, resp.Header().Get("Retry-After"))
		}
	})
}

// TestBearerKeyUnusable: a published key that cannot verify is a server fault, 503.
func TestBearerKeyUnusable(t *testing.T) {
	t.Parallel()
	rg := newRig(t, func(o *bearer.Options) { o.Tokens = validator{err: fmt.Errorf("verify: %w", tokens.ErrKeyUnusable)} })
	if c := problemCode(t, rg.call(t, http.MethodGet, "/v1/me", "Authorization: Bearer x.y.z"), http.StatusServiceUnavailable); c != "UNAVAILABLE" {
		t.Errorf("code %q", c)
	}
}

// TestBearerRestricted is T-28 (G-7): on every bearer operation of the contract, a restricted
// session's token reaches the handler exactly where the operation is marked x-auth1-restricted,
// and is refused 403 ACCOUNT_RESTRICTED everywhere else, before the handler; a full token
// reaches every one.
func TestBearerRestricted(t *testing.T) {
	t.Parallel()
	rg := newRig(t, nil)
	suspended := rg.session(t, account.StatusSuspended)
	banned := rg.session(t, account.StatusBanned)
	full := rg.session(t, account.StatusActive)
	allowed := 0
	for id, op := range gen.Operations {
		if !op.IsBearer() {
			continue
		}
		path := strings.NewReplacer("{sessionId}", uuid.NewString(), "{flowId}", uuid.NewString()).Replace(op.Path)
		for _, s := range []session{suspended, banned} {
			resp := rg.call(t, op.Method, path, "Authorization: Bearer "+s.token)
			reached, p, _ := rg.wasReached()
			if op.Restricted {
				if resp.Code != http.StatusNoContent || !reached || !p.Restricted {
					t.Errorf("%s: restricted token: status %d, reached %v, principal restricted %v; want it accepted", id, resp.Code, reached, p.Restricted)
				}
				continue
			}
			if c := problemCode(t, resp, http.StatusForbidden); c != "ACCOUNT_RESTRICTED" || reached {
				t.Errorf("%s: restricted token: code %q, reached %v; want ACCOUNT_RESTRICTED before the handler", id, c, reached)
			}
		}
		if op.Restricted {
			allowed++
		}
		if resp := rg.call(t, op.Method, path, "Authorization: Bearer "+full.token); resp.Code != http.StatusNoContent {
			t.Errorf("%s: full token: status %d", id, resp.Code)
		}
	}
	if allowed != 4 {
		t.Errorf("%d operations accept a restricted token, want the 4 of TDD-04 §1", allowed)
	}
}

// TestBearerRestrictedByStatus: a full token of an account suspended or banned since it was
// issued is restricted from then on, by the status the middleware reads (SDD §8.1): refused on
// updateMe, accepted on getMe with a restricted principal.
func TestBearerRestrictedByStatus(t *testing.T) {
	t.Parallel()
	for _, status := range []account.Status{account.StatusSuspended, account.StatusBanned} {
		t.Run(string(status), func(t *testing.T) {
			t.Parallel()
			rg := newRig(t, nil)
			s := rg.session(t, account.StatusActive)
			rg.states.set(s.id, app.IntrospectedSession{AccountID: s.account, ClientID: clientID, Live: true, Status: status})
			if c := problemCode(t, rg.call(t, http.MethodPatch, "/v1/me", "Authorization: Bearer "+s.token), http.StatusForbidden); c != "ACCOUNT_RESTRICTED" {
				t.Errorf("updateMe: code %q, want ACCOUNT_RESTRICTED", c)
			}
			resp := rg.call(t, http.MethodGet, "/v1/me", "Authorization: Bearer "+s.token)
			if reached, p, _ := rg.wasReached(); resp.Code != http.StatusNoContent || !reached || !p.Restricted {
				t.Errorf("getMe: status %d, reached %v, restricted %v; want a restricted principal", resp.Code, reached, p.Restricted)
			}
		})
	}
}

// TestBearerNotBearerOp: an operation without the bearer scheme is passed through untouched,
// whatever Authorization says.
func TestBearerNotBearerOp(t *testing.T) {
	t.Parallel()
	rg := newRig(t, nil)
	if resp := rg.call(t, http.MethodPost, "/v1/sessions", "Authorization: Bearer garbage"); resp.Code != http.StatusNoContent {
		t.Errorf("signIn: status %d, want 204", resp.Code)
	}
	if reached, _, found := rg.wasReached(); !reached || found {
		t.Errorf("reached %v, principal %v", reached, found)
	}
}

// TestBearerClearsCookie: on signOut, which accepts the refresh cookie, a token refused as invalid
// or for its session gives way to the cookie the request carried: the handler is reached without
// a principal, to sign out by the cookie. A token that cannot be checked (503) keeps the cookie, so
// the client can retry; refusals without the cookie, or of an operation that does not accept it,
// set no cookie.
func TestBearerClearsCookie(t *testing.T) {
	t.Parallel()
	rg := newRig(t, nil)
	cookie := "Cookie: " + browser.CookieName + "=abc"
	gone := rg.session(t, account.StatusActive)
	rg.states.set(gone.id, app.IntrospectedSession{AccountID: gone.account, ClientID: clientID, Status: account.StatusActive})
	for name, auth := range map[string]string{"invalid token": "Authorization: Bearer garbage", "session not live": "Authorization: Bearer " + gone.token} {
		resp := rg.call(t, http.MethodDelete, "/v1/sessions/current", auth, cookie)
		if reached, _, found := rg.wasReached(); resp.Code != http.StatusNoContent || !reached || found {
			t.Errorf("signOut, %s, with the cookie: status %d, reached %v, principal %v; want the handler without a principal", name, resp.Code, reached, found)
		}
		if got := resp.Header().Get("Set-Cookie"); got != "" {
			t.Errorf("signOut, %s, with the cookie: the middleware set %q", name, got)
		}
	}
	resp := rg.call(t, http.MethodDelete, "/v1/sessions/current", "Authorization: Bearer garbage")
	if c := problemCode(t, resp, http.StatusUnauthorized); c != "TOKEN_INVALID" || resp.Header().Get("Set-Cookie") != "" {
		t.Errorf("signOut refusal without the cookie: code %q, Set-Cookie %q", c, resp.Header().Get("Set-Cookie"))
	}
	resp = rg.call(t, http.MethodGet, "/v1/me", "Authorization: Bearer garbage", cookie)
	if got := resp.Header().Get("Set-Cookie"); got != "" {
		t.Errorf("getMe refusal: Set-Cookie %q", got)
	}

	failing := newRig(t, nil)
	s := failing.session(t, account.StatusActive)
	failing.states.err = errors.New("connection refused")
	resp = failing.call(t, http.MethodDelete, "/v1/sessions/current", "Authorization: Bearer "+s.token, cookie)
	if c := problemCode(t, resp, http.StatusServiceUnavailable); c != "UNAVAILABLE" || resp.Header().Get("Set-Cookie") != "" {
		t.Errorf("signOut that cannot be checked: code %q, Set-Cookie %q; want 503 keeping the cookie", c, resp.Header().Get("Set-Cookie"))
	}
	if reached, _, _ := failing.wasReached(); reached {
		t.Error("signOut that cannot be checked reached the handler")
	}
}

// TestBearerLogs: a refusal logs the route pattern and the decision, never the token or what it
// names (G-6).
func TestBearerLogs(t *testing.T) {
	t.Parallel()
	rg := newRig(t, nil)
	s := rg.session(t, account.StatusSuspended)
	rg.call(t, http.MethodPatch, "/v1/me", "Authorization: Bearer "+s.token)
	rg.states.set(s.id, app.IntrospectedSession{AccountID: s.account, ClientID: clientID})
	rg.call(t, http.MethodGet, "/v1/me", "Authorization: Bearer "+s.token)
	logs := rg.logs.String()
	for _, secret := range []string{s.token, s.account.String(), s.id.String(), clientID} {
		if strings.Contains(logs, secret) {
			t.Errorf("the log holds %q:\n%s", secret, logs)
		}
	}
	for _, want := range []string{`"route":"/v1/me"`, `"decision":"restricted"`, `"decision":"session"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %s:\n%s", want, logs)
		}
	}
}

// TestPrincipalRedacts: a principal prints and logs without its ids.
func TestPrincipalRedacts(t *testing.T) {
	t.Parallel()
	p := bearer.Principal{AccountID: uuid.New(), SessionID: uuid.New(), ClientID: clientID}
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "p", p)
	for _, s := range []string{fmt.Sprintf("%v %+v %#v %s", p, p, p, p), buf.String()} {
		if strings.Contains(s, p.AccountID.String()) || strings.Contains(s, p.SessionID.String()) || strings.Contains(s, clientID) {
			t.Errorf("printed %q", s)
		}
	}
}

// TestFromWith: With puts a principal where From finds it, for handler tests.
func TestFromWith(t *testing.T) {
	t.Parallel()
	if _, ok := bearer.From(context.Background()); ok {
		t.Error("a principal in an empty context")
	}
	p := bearer.Principal{AccountID: uuid.New(), SessionID: uuid.New(), ClientID: clientID, Restricted: true}
	if got, ok := bearer.From(bearer.With(context.Background(), p)); !ok || got != p {
		t.Errorf("From = %#v, %v", got, ok)
	}
}

// TestNewRefuses: New refuses options missing a dependency.
func TestNewRefuses(t *testing.T) {
	t.Parallel()
	full := bearer.Options{Match: gen.Match(""), Tokens: validator{}, Sessions: &states{}, Problems: problem.New(slog.Default()),
		Logger: slog.Default()}
	for name, edit := range map[string]func(*bearer.Options){
		"match":    func(o *bearer.Options) { o.Match = nil },
		"tokens":   func(o *bearer.Options) { o.Tokens = nil },
		"sessions": func(o *bearer.Options) { o.Sessions = nil },
		"problems": func(o *bearer.Options) { o.Problems = nil },
		"logger":   func(o *bearer.Options) { o.Logger = nil },
	} {
		o := full
		edit(&o)
		if _, err := bearer.New(o); err == nil {
			t.Errorf("without %s: no error", name)
		}
	}
}

package app_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

// introToken is the one token the fake validator accepts.
const introToken = "eyJ.valid.token" //nolint:gosec // a fake token for a fake validator

var (
	introSub = uuid.MustParse("019a4a3e-0000-7000-8000-0000000000a1")
	introSID = uuid.MustParse("019a4a3e-0000-7000-8000-0000000000b1")
	introJTI = uuid.MustParse("019a4a3e-0000-7000-8000-0000000000c1")
)

// introClaims are the claims of introToken: a full token of client web.
func introClaims() app.AccessClaims {
	iat := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	return app.AccessClaims{
		Subject: introSub, SessionID: introSID, ID: introJTI, Audience: "https://api.example.com", ClientID: "web",
		Roles: []string{"user"}, AMR: []string{"pwd", "otp", "mfa"}, ExpiresAt: iat.Add(15 * time.Minute), IssuedAt: iat,
	}
}

// fakeAccessTokens accepts introToken with claims, answers err for any token when set, and
// refuses every other token.
type fakeAccessTokens struct {
	claims app.AccessClaims
	err    error
}

func (f fakeAccessTokens) ValidateAccess(token string) (app.AccessClaims, error) {
	if f.err != nil {
		return app.AccessClaims{}, f.err
	}
	if token != introToken {
		return app.AccessClaims{}, fmt.Errorf("%w: bad signature", app.ErrAccessTokenInvalid)
	}
	return f.claims, nil
}

// fakeIntroStore holds at most one session and counts its reads.
type fakeIntroStore struct {
	s     app.IntrospectedSession
	found bool
	err   error
	reads int
}

func (f *fakeIntroStore) IntrospectSession(_ context.Context, id uuid.UUID) (app.IntrospectedSession, bool, error) {
	f.reads++
	if f.err != nil {
		return app.IntrospectedSession{}, false, f.err
	}
	if !f.found || id != introSID {
		return app.IntrospectedSession{}, false, nil
	}
	return f.s, true, nil
}

// introEnv is the use case over the fakes, with its logs captured.
type introEnv struct {
	tokens fakeAccessTokens
	store  *fakeIntroStore
	logs   *bytes.Buffer
	in     *app.Introspection
}

// liveSession is the live session of introToken, its account in status.
func liveSession(status account.Status) app.IntrospectedSession {
	return app.IntrospectedSession{AccountID: introSub, ClientID: "web", Live: true, Status: status}
}

func newIntroEnv(t *testing.T, claims app.AccessClaims, s app.IntrospectedSession) *introEnv {
	t.Helper()
	e := &introEnv{tokens: fakeAccessTokens{claims: claims}, store: &fakeIntroStore{s: s, found: true}, logs: &bytes.Buffer{}}
	in, err := app.NewIntrospection(app.IntrospectionDeps{
		Tokens: &e.tokens, Store: e.store, Clients: []string{"web", "admin"},
		Logger: slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatal(err)
	}
	e.in = in
	return e
}

// caller is the introspecting service.
var introCaller = app.ServiceCaller{ID: "spiffe://cluster.local/ns/test/sa/gateway", Scopes: []string{"tokens:introspect"}}

// set replaces the fake's answers after the use case is built.
func (f *fakeAccessTokens) set(claims app.AccessClaims, err error) { f.claims, f.err = claims, err }

func TestNewIntrospectionRefuses(t *testing.T) {
	t.Parallel()
	logger := slog.New(slog.DiscardHandler)
	for name, d := range map[string]app.IntrospectionDeps{
		"tokens":  {Store: &fakeIntroStore{}, Clients: []string{"web"}, Logger: logger},
		"store":   {Tokens: fakeAccessTokens{}, Clients: []string{"web"}, Logger: logger},
		"clients": {Tokens: fakeAccessTokens{}, Store: &fakeIntroStore{}, Logger: logger},
		"logger":  {Tokens: fakeAccessTokens{}, Store: &fakeIntroStore{}, Clients: []string{"web"}},
	} {
		if _, err := app.NewIntrospection(d); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("without %s: err = %v", name, err)
		}
	}
}

func TestIntrospectActive(t *testing.T) {
	t.Parallel()
	e := newIntroEnv(t, introClaims(), liveSession(account.StatusActive))
	got, err := e.in.Introspect(t.Context(), introCaller, introToken)
	if err != nil {
		t.Fatal(err)
	}
	want := app.Introspected{Active: &app.ActiveToken{Claims: introClaims(), Status: account.StatusActive}}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("Introspect (-want +got):\n%s", d)
	}
}

// TestIntrospectCurrentStatus: the status answered is the account's now, with the token's own
// roles (TDD-04 §6 step 5; T-8 for banned).
func TestIntrospectCurrentStatus(t *testing.T) {
	t.Parallel()
	restricted := introClaims()
	restricted.Audience, restricted.Roles = "https://auth.example.com/self", []string{}
	tests := []struct {
		name   string
		claims app.AccessClaims
		status account.Status
	}{
		{"full token, account suspended now", introClaims(), account.StatusSuspended},
		{"full token, account banned now (T-8)", introClaims(), account.StatusBanned},
		{"restricted token, account banned (T-8)", restricted, account.StatusBanned},
		{"restricted token, account active again", restricted, account.StatusActive},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newIntroEnv(t, tt.claims, liveSession(tt.status))
			got, err := e.in.Introspect(t.Context(), introCaller, introToken)
			if err != nil {
				t.Fatal(err)
			}
			want := app.Introspected{Active: &app.ActiveToken{Claims: tt.claims, Status: tt.status}}
			if d := cmp.Diff(want, got); d != "" {
				t.Errorf("Introspect (-want +got):\n%s", d)
			}
		})
	}
}

// TestIntrospectInactive: each check of TDD-04 §6 step 4 alone answers Introspected{}; removing
// any one check fails its row.
func TestIntrospectInactive(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		token  string
		claims func(*app.AccessClaims)
		edit   func(*fakeIntroStore)
		reason string
		reads  int
	}{
		{name: "token refused", token: "forged", reason: "token", reads: 0},
		{name: "client no longer configured", claims: func(c *app.AccessClaims) { c.ClientID = "gone" },
			edit: func(s *fakeIntroStore) { s.s.ClientID = "gone" }, reason: "client_unknown", reads: 0},
		{name: "unknown session", edit: func(s *fakeIntroStore) { s.found = false }, reason: "session_unknown", reads: 1},
		{name: "revoked or expired session", edit: func(s *fakeIntroStore) { s.s.Live = false }, reason: "session_not_live", reads: 1},
		{name: "another account's session", edit: func(s *fakeIntroStore) { s.s.AccountID = uuid.New() }, reason: "session_mismatch", reads: 1},
		{name: "another client's session", edit: func(s *fakeIntroStore) { s.s.ClientID = "admin" }, reason: "session_mismatch", reads: 1},
		{name: "deleted account", edit: func(s *fakeIntroStore) { s.s.Status = account.StatusDeleted }, reason: "account_status", reads: 1},
		{name: "pending account", edit: func(s *fakeIntroStore) { s.s.Status = account.StatusPending }, reason: "account_status", reads: 1},
		{name: "unknown status", edit: func(s *fakeIntroStore) { s.s.Status = "frozen" }, reason: "account_status", reads: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			claims := introClaims()
			if tt.claims != nil {
				tt.claims(&claims)
			}
			e := newIntroEnv(t, claims, liveSession(account.StatusActive))
			if tt.edit != nil {
				tt.edit(e.store)
			}
			token := introToken
			if tt.token != "" {
				token = tt.token
			}
			got, err := e.in.Introspect(t.Context(), introCaller, token)
			if err != nil {
				t.Fatal(err)
			}
			if d := cmp.Diff(app.Introspected{}, got); d != "" {
				t.Errorf("Introspect (-want +got):\n%s", d)
			}
			if e.store.reads != tt.reads {
				t.Errorf("store reads = %d, want %d", e.store.reads, tt.reads)
			}
			if !strings.Contains(e.logs.String(), `"reason":"`+tt.reason+`"`) {
				t.Errorf("logs lack reason %q:\n%s", tt.reason, e.logs)
			}
		})
	}
}

func TestIntrospectFaults(t *testing.T) {
	t.Parallel()
	t.Run("store", func(t *testing.T) {
		t.Parallel()
		e := newIntroEnv(t, introClaims(), liveSession(account.StatusActive))
		e.store.err = errors.New("connection refused")
		_, err := e.in.Introspect(t.Context(), introCaller, introToken)
		wantCode(t, err, domain.CodeUnavailable)
		if de := new(domain.Error); !errors.As(err, &de) || de.RetryAfter != time.Second {
			t.Errorf("%v; want a retry after 1s", err)
		}
		logs := e.logs.String()
		if !strings.Contains(logs, `"level":"ERROR"`) || !strings.Contains(logs, `"caller":"`+introCaller.ID+`"`) {
			t.Errorf("a store failure is not logged at error with its caller:\n%s", logs)
		}
	})
	t.Run("request ended", func(t *testing.T) {
		t.Parallel()
		e := newIntroEnv(t, introClaims(), liveSession(account.StatusActive))
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		e.store.err = context.Canceled
		_, err := e.in.Introspect(ctx, introCaller, introToken)
		wantCode(t, err, domain.CodeUnavailable)
		if logs := e.logs.String(); strings.Contains(logs, `"level":"ERROR"`) {
			t.Errorf("a request its caller ended is logged as a store failure:\n%s", logs)
		}
	})
	t.Run("published keys not known yet", func(t *testing.T) {
		t.Parallel()
		e := newIntroEnv(t, introClaims(), liveSession(account.StatusActive))
		e.tokens.set(app.AccessClaims{}, app.ErrPublishedKeysUnknown)
		_, err := e.in.Introspect(t.Context(), introCaller, introToken)
		wantCode(t, err, domain.CodeUnavailable)
		if e.store.reads != 0 {
			t.Errorf("store read %d times before the keys are known", e.store.reads)
		}
	})
	t.Run("unusable key", func(t *testing.T) {
		t.Parallel()
		e := newIntroEnv(t, introClaims(), liveSession(account.StatusActive))
		e.tokens.set(app.AccessClaims{}, fmt.Errorf("%w: alg XX999", app.ErrSigningKeyUnusable))
		_, err := e.in.Introspect(t.Context(), introCaller, introToken)
		wantCode(t, err, domain.CodeUnavailable)
		if e.store.reads != 0 {
			t.Errorf("store read %d times after a key fault", e.store.reads)
		}
		if !strings.Contains(e.logs.String(), `"level":"ERROR"`) {
			t.Errorf("no error logged for an unusable key:\n%s", e.logs)
		}
	})
}

// TestIntrospectLogsNoToken: neither the token nor any claim reaches the logs, active or not.
func TestIntrospectLogsNoToken(t *testing.T) {
	t.Parallel()
	e := newIntroEnv(t, introClaims(), liveSession(account.StatusActive))
	for _, tok := range []string{introToken, "forged.token.value"} {
		if _, err := e.in.Introspect(t.Context(), introCaller, tok); err != nil {
			t.Fatal(err)
		}
	}
	e.store.s.Live = false
	if _, err := e.in.Introspect(t.Context(), introCaller, introToken); err != nil {
		t.Fatal(err)
	}
	logs := e.logs.String()
	if logs == "" {
		t.Fatal("no logs: the test checks nothing")
	}
	for _, secret := range []string{introToken, "forged.token.value", introSub.String(), introSID.String(), introJTI.String()} {
		if strings.Contains(logs, secret) {
			t.Errorf("logs hold %q:\n%s", secret, logs)
		}
	}
}

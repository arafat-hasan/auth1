package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/arafat-hasan/auth1/internal/testing/apitest"
	"github.com/arafat-hasan/auth1/internal/testing/redistest"
)

// The refresh API tests run serve with the example's web client (cookie transport, origin
// https://www.example.com), the secure client (origin https://secure.example.com) and a native
// client (nativeClient: body transport). Each account is registered and signed in through the API.

const (
	webOrigin    = "https://www.example.com"
	secureOrigin = "https://secure.example.com"
)

// startRefreshServer is startSignInServer with the native client too.
func startRefreshServer(t *testing.T, environ ...string) signInServer {
	t.Helper()
	rds := redistest.NewServer(t)
	edit := func(t *testing.T, cfg string) string {
		t.Helper()
		out := strings.Replace(withSecureClient(t, cfg), "\nidentifiers:", "\n"+nativeClient+"\nidentifiers:", 1)
		if !strings.Contains(out, "id: native") {
			t.Fatal("could not add the native client")
		}
		return out
	}
	s := startRegServerEdit(t, edit, append([]string{
		"AUTH1_REDIS_ADDRESS=" + rds.Addr(),
		"AUTH1_RATE_LIMITS_REGISTRATION_IP_LIMIT=100", "AUTH1_RATE_LIMITS_SIGN_IN_IP_LIMIT=1000",
		"AUTH1_RATE_LIMITS_SEND_IP_LIMIT=100", "AUTH1_RATE_LIMITS_VERIFY_IP_LIMIT=100",
	}, environ...)...)
	return signInServer{regServer: s, redis: rds}
}

// refreshReq is a refresh request: the cookie, Origin and body, each optional.
type refreshReq struct{ cookie, origin, body string }

// refresh posts r to /v1/sessions/refresh and checks the exchange against the contract.
func (s signInServer) refresh(t *testing.T, r refreshReq) answer {
	t.Helper()
	build := func(base string) *http.Request {
		var body io.Reader
		if r.body != "" {
			body = strings.NewReader(r.body)
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/v1/sessions/refresh", body)
		if err != nil {
			t.Fatal(err)
		}
		if r.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if r.origin != "" {
			req.Header.Set("Origin", r.origin)
		}
		if r.cookie != "" {
			req.Header.Set("Cookie", "__Secure-auth1_rt="+r.cookie)
		}
		return req
	}
	resp, err := http.DefaultClient.Do(build(s.api))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	apitest.New(t).Check(t, build(""), resp)
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	a := answer{status: resp.StatusCode, header: resp.Header, raw: raw}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &a.body); err != nil {
			t.Fatalf("refresh body %s: %v", raw, err)
		}
	}
	return a
}

// webSession registers email and signs it in on the web client, returning the refresh cookie.
func (s signInServer) webSession(t *testing.T, email string) string {
	t.Helper()
	s.account(t, email)
	a := s.signIn(t, "web", email, regPassword, "")
	a.want(t, http.StatusOK, "")
	c := a.cookie("__Secure-auth1_rt")
	if c == "" {
		t.Fatal("no refresh cookie")
	}
	return c
}

// backdate moves the token's rotation 11 s back, past the example's 10 s grace window.
func (s signInServer) backdate(t *testing.T, token string) {
	t.Helper()
	h := sha256.Sum256([]byte(token))
	s.exec(t, "UPDATE refresh_tokens SET rotated_at = now() - interval '11 seconds' WHERE token_hash = $1", h[:])
}

var (
	successorCookie = regexp.MustCompile(`^__Secure-auth1_rt=[A-Za-z0-9_-]{43}; Path=/v1/sessions; Max-Age=259\d{4}; HttpOnly; Secure; SameSite=Strict$`)
	clearedCookie   = regexp.MustCompile(`^__Secure-auth1_rt=; Path=/v1/sessions; Max-Age=0; HttpOnly; Secure; SameSite=Strict$`)
)

func TestRefreshAPICookie(t *testing.T) {
	s := startRefreshServer(t)
	old := s.webSession(t, "cookie@example.org")
	a := s.refresh(t, refreshReq{cookie: old, origin: webOrigin})
	a.want(t, http.StatusOK, "")
	if got := a.header.Values("Set-Cookie"); len(got) != 1 || !successorCookie.MatchString(got[0]) {
		t.Errorf("Set-Cookie = %q, want the successor cookie", got)
	}
	if a.cookie("__Secure-auth1_rt") == old {
		t.Error("the cookie was not rotated")
	}
	if _, ok := a.body["refresh_token"]; ok {
		t.Error("a browser client got the refresh token in the body")
	}
	if a.header.Get("Cache-Control") != "no-store" || a.body["account_status"] != "active" {
		t.Errorf("Cache-Control %q, account_status %v", a.header.Get("Cache-Control"), a.body["account_status"])
	}
	if c := claims(t, a.body["access_token"].(string)); c["aud"] != "example-web" {
		t.Errorf("aud = %v, want example-web", c["aud"])
	}
}

func TestRefreshAPIBody(t *testing.T) {
	s := startRefreshServer(t)
	s.account(t, "native@example.org")
	in := s.signIn(t, "native", "native@example.org", regPassword, "")
	in.want(t, http.StatusOK, "")
	tok, _ := in.body["refresh_token"].(string)
	if tok == "" {
		t.Fatal("the native sign-in has no refresh_token")
	}
	a := s.refresh(t, refreshReq{body: `{"refresh_token":"` + tok + `"}`})
	a.want(t, http.StatusOK, "")
	next, _ := a.body["refresh_token"].(string)
	if next == "" || next == tok {
		t.Errorf("refresh_token %q, want a new one", next)
	}
	if got := a.header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("a native client got Set-Cookie %q", got)
	}
}

// T-14 through the API: within the window the same successor; after it, the session is revoked
// and both tokens are refused, and the cookie is cleared.
func TestRefreshAPIGraceAndReuse(t *testing.T) {
	s := startRefreshServer(t)
	old := s.webSession(t, "t14@example.org")
	first := s.refresh(t, refreshReq{cookie: old, origin: webOrigin})
	first.want(t, http.StatusOK, "")
	successor := first.cookie("__Secure-auth1_rt")
	again := s.refresh(t, refreshReq{cookie: old, origin: webOrigin})
	again.want(t, http.StatusOK, "")
	if again.cookie("__Secure-auth1_rt") != successor {
		t.Error("within the grace window the same successor must be returned")
	}

	s.backdate(t, old)
	reuse := s.refresh(t, refreshReq{cookie: old, origin: webOrigin})
	reuse.want(t, http.StatusUnauthorized, "SESSION_INVALID")
	if got := reuse.header.Values("Set-Cookie"); len(got) != 1 || !clearedCookie.MatchString(got[0]) {
		t.Errorf("Set-Cookie = %q, want the cookie cleared", got)
	}
	s.refresh(t, refreshReq{cookie: successor, origin: webOrigin}).want(t, http.StatusUnauthorized, "SESSION_INVALID")
	var reason string
	if err := s.db.QueryRowContext(t.Context(), "SELECT revoke_reason FROM sessions WHERE revoke_reason IS NOT NULL").Scan(&reason); err != nil || reason != "refresh_reuse" {
		t.Errorf("revoke_reason = %q (%v), want refresh_reuse", reason, err)
	}
}

// T-8 (part): a banned account's refresh yields a token with the self audience, which a relying
// service's audience check refuses.
func TestRefreshAPIBanned(t *testing.T) {
	s := startRefreshServer(t)
	old := s.webSession(t, "t8@example.org")
	s.exec(t, "UPDATE accounts SET status = 'banned', status_reason = 'abuse', status_changed_at = now()")
	a := s.refresh(t, refreshReq{cookie: old, origin: webOrigin})
	a.want(t, http.StatusOK, "")
	c := claims(t, a.body["access_token"].(string))
	if c["aud"] != "https://id.example.com" || c["status"] != "banned" || len(c["roles"].([]any)) != 0 {
		t.Errorf("claims aud %v, status %v, roles %v; want the self audience, banned, no roles", c["aud"], c["status"], c["roles"])
	}
	if c["aud"] == "example-web" || a.body["account_status"] != "banned" {
		t.Errorf("a relying service on example-web would accept it (aud %v), account_status %v", c["aud"], a.body["account_status"])
	}
}

func TestRefreshAPICrossOrigin(t *testing.T) {
	s := startRefreshServer(t)
	old := s.webSession(t, "cors@example.org")
	for _, origin := range []string{"https://evil.example.net", ""} {
		a := s.refresh(t, refreshReq{cookie: old, origin: origin})
		a.want(t, http.StatusForbidden, "ORIGIN_NOT_ALLOWED")
		if a.header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("origin %q got Access-Control-Allow-Origin", origin)
		}
	}
	// Another client's origin: allowed for CORS, but not this session's client.
	s.refresh(t, refreshReq{cookie: old, origin: secureOrigin}).want(t, http.StatusForbidden, "ORIGIN_NOT_ALLOWED")

	a := s.refresh(t, refreshReq{cookie: old, origin: webOrigin})
	a.want(t, http.StatusOK, "")
	if a.header.Get("Access-Control-Allow-Origin") != webOrigin || a.header.Get("Access-Control-Allow-Credentials") != "true" {
		t.Errorf("CORS headers %v", a.header)
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodOptions, s.api+"/v1/sessions/refresh", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", webOrigin)
	req.Header.Set("Access-Control-Request-Method", "POST")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Methods") != "GET, POST, PUT, PATCH, DELETE" {
		t.Errorf("preflight %d %v", resp.StatusCode, resp.Header)
	}
}

func TestRefreshAPIBothTokens(t *testing.T) {
	s := startRefreshServer(t)
	old := s.webSession(t, "both@example.org")
	s.refresh(t, refreshReq{cookie: old, origin: webOrigin, body: `{"refresh_token":"x"}`}).want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	none := s.refresh(t, refreshReq{origin: webOrigin})
	none.want(t, http.StatusUnauthorized, "SESSION_INVALID")
	if got := none.header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("a request without the cookie got Set-Cookie %q", got)
	}
}

// TestServeMiddlewareOrder: CORS comes before the rate limit, so a 429 to an allowed origin
// carries the headers a browser needs to read it.
func TestServeMiddlewareOrder(t *testing.T) {
	s := startRefreshServer(t, "AUTH1_RATE_LIMITS_GLOBAL_IP_LIMIT=2")
	var last *http.Response
	for range 3 {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.api+"/.well-known/jwks.json", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Origin", webOrigin)
		if last, err = http.DefaultClient.Do(req); err != nil {
			t.Fatal(err)
		}
		_ = last.Body.Close()
	}
	if last.StatusCode != http.StatusTooManyRequests || last.Header.Get("Access-Control-Allow-Origin") != webOrigin {
		t.Errorf("status %d, Access-Control-Allow-Origin %q; want 429 readable by the origin", last.StatusCode, last.Header.Get("Access-Control-Allow-Origin"))
	}
}

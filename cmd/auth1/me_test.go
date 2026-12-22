package main

// The bearer operations through serve (TDD-04 §1, §2): /v1/me, the account's sessions and
// sign-out, the restricted check (T-28) and sign-out ending the refresh token.

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

// meReq is a request to a bearer operation: the access token, body, refresh cookie and Origin,
// each optional.
type meReq struct{ method, path, token, body, cookie, origin string }

// call sends r and checks the exchange against the contract.
func (s signInServer) call(t *testing.T, r meReq) answer {
	t.Helper()
	build := func(base string) *http.Request {
		var body io.Reader
		if r.body != "" {
			body = strings.NewReader(r.body)
		}
		req, err := http.NewRequestWithContext(context.Background(), r.method, base+r.path, body)
		if err != nil {
			t.Fatal(err)
		}
		if r.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if r.token != "" {
			req.Header.Set("Authorization", "Bearer "+r.token)
		}
		if r.cookie != "" {
			req.Header.Set("Cookie", "__Secure-auth1_rt="+r.cookie)
		}
		if r.origin != "" {
			req.Header.Set("Origin", r.origin)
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
			t.Fatalf("%s %s: body %s: %v", r.method, r.path, raw, err)
		}
	}
	return a
}

// nativeTokens signs email in on the native client and returns the access and refresh tokens.
func (s signInServer) nativeTokens(t *testing.T, email string) (access, refresh string) {
	t.Helper()
	a := s.signIn(t, "native", email, regPassword, "")
	a.want(t, http.StatusOK, "")
	return a.body["access_token"].(string), a.body["refresh_token"].(string)
}

// mySessions lists the token's account's sessions.
func (s signInServer) mySessions(t *testing.T, token string) []map[string]any {
	t.Helper()
	a := s.call(t, meReq{method: http.MethodGet, path: "/v1/me/sessions", token: token})
	a.want(t, http.StatusOK, "")
	var out []map[string]any
	for _, v := range a.body["sessions"].([]any) {
		out = append(out, v.(map[string]any))
	}
	return out
}

// otherSession is the id of a session in list that is not the current one.
func otherSession(t *testing.T, list []map[string]any) string {
	t.Helper()
	for _, s := range list {
		if s["current"] != true {
			return s["session_id"].(string)
		}
	}
	t.Fatalf("no other session in %v", list)
	return ""
}

// wantInvalidToken checks a 401 TOKEN_INVALID with the RFC 6750 challenge for a refused token.
func wantInvalidToken(t *testing.T, a answer) {
	t.Helper()
	a.want(t, http.StatusUnauthorized, "TOKEN_INVALID")
	if got := a.header.Get("WWW-Authenticate"); got != `Bearer error="invalid_token"` {
		t.Errorf("WWW-Authenticate %q", got)
	}
}

func TestMeThroughAPI(t *testing.T) {
	s := startRefreshServer(t)
	id := s.account(t, "ada@example.org") // a web session from completing the registration
	tok, _ := s.nativeTokens(t, "ada@example.org")

	me := s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: tok})
	me.want(t, http.StatusOK, "")
	ids, _ := me.body["identifiers"].([]any)
	if me.body["account_id"] != id.String() || me.body["status"] != "active" || len(ids) != 1 {
		t.Fatalf("me %s", me.raw)
	}
	if ident := ids[0].(map[string]any); ident["masked"] != "a•••@example.org" || ident["value"] != nil {
		t.Errorf("identifier %v, want masked only", ident)
	}

	up := s.call(t, meReq{method: http.MethodPatch, path: "/v1/me", token: tok, body: `{"display_name":"Ada L."}`})
	up.want(t, http.StatusOK, "")
	if up.body["display_name"] != "Ada L." {
		t.Errorf("after PATCH: %s", up.raw)
	}
	var events int
	if err := s.db.QueryRowContext(t.Context(), "SELECT count(*) FROM outbox WHERE subject = $1 AND type = 'account.profile_updated'", id).Scan(&events); err != nil || events != 1 {
		t.Errorf("profile_updated events %d, %v; want 1", events, err)
	}

	list := s.mySessions(t, tok)
	if len(list) != 2 {
		t.Fatalf("%d sessions, want 2", len(list))
	}
	s.call(t, meReq{method: http.MethodDelete, path: "/v1/me/sessions/" + otherSession(t, list), token: tok}).want(t, http.StatusNoContent, "")
	if got := s.mySessions(t, tok); len(got) != 1 || got[0]["current"] != true {
		t.Errorf("after revoking the other: %v", got)
	}

	other, _ := s.nativeTokens(t, "ada@example.org")
	s.call(t, meReq{method: http.MethodDelete, path: "/v1/me/sessions", token: tok}).want(t, http.StatusNoContent, "")
	wantInvalidToken(t, s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: other}))
	s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: tok}).want(t, http.StatusOK, "")
}

// TestT28RestrictedToken: a restricted token is accepted on GET /v1/me, the session list, revoking
// one session and sign-out, and refused elsewhere with ACCOUNT_RESTRICTED.
func TestT28RestrictedToken(t *testing.T) {
	s := startRefreshServer(t)
	id := s.account(t, "sus@example.org")
	s.exec(t, "UPDATE accounts SET status = 'suspended', status_reason = 'admin_action' WHERE id = $1", id)
	tok, _ := s.nativeTokens(t, "sus@example.org")
	if c := claims(t, tok); c["aud"] != "https://id.example.com" {
		t.Fatalf("aud %v, want the self audience", c["aud"])
	}

	me := s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: tok})
	me.want(t, http.StatusOK, "")
	if me.body["status"] != "suspended" || len(me.body["roles"].([]any)) != 0 {
		t.Errorf("restricted me %s", me.raw)
	}
	list := s.mySessions(t, tok)
	s.call(t, meReq{method: http.MethodPatch, path: "/v1/me", token: tok, body: `{"display_name":"X"}`}).want(t, http.StatusForbidden, "ACCOUNT_RESTRICTED")
	s.call(t, meReq{method: http.MethodDelete, path: "/v1/me/sessions", token: tok}).want(t, http.StatusForbidden, "ACCOUNT_RESTRICTED")
	s.call(t, meReq{method: http.MethodPost, path: "/v1/me/password", token: tok,
		body: `{"current_password":"x","new_password":"y"}`}).want(t, http.StatusForbidden, "ACCOUNT_RESTRICTED")
	s.call(t, meReq{method: http.MethodDelete, path: "/v1/me/sessions/" + otherSession(t, list), token: tok}).want(t, http.StatusNoContent, "")
	s.call(t, meReq{method: http.MethodDelete, path: "/v1/sessions/current", token: tok}).want(t, http.StatusNoContent, "")
	wantInvalidToken(t, s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: tok}))
}

// TestSignOutStopsRefresh: after sign-out by cookie or by access token, the session's refresh
// token is refused; the cookie request has its cookie cleared.
func TestSignOutStopsRefresh(t *testing.T) {
	s := startRefreshServer(t)
	cookie := s.webSession(t, "web@example.org")
	out := s.call(t, meReq{method: http.MethodDelete, path: "/v1/sessions/current", cookie: cookie, origin: webOrigin})
	out.want(t, http.StatusNoContent, "")
	if got := out.header.Values("Set-Cookie"); len(got) != 1 || !clearedCookie.MatchString(got[0]) {
		t.Errorf("Set-Cookie %q, want the cleared cookie", got)
	}
	s.refresh(t, refreshReq{cookie: cookie, origin: webOrigin}).want(t, http.StatusUnauthorized, "SESSION_INVALID")

	s.account(t, "native@example.org")
	tok, rt := s.nativeTokens(t, "native@example.org")
	out = s.call(t, meReq{method: http.MethodDelete, path: "/v1/sessions/current", token: tok})
	out.want(t, http.StatusNoContent, "")
	if got := out.header.Values("Set-Cookie"); len(got) != 0 {
		t.Errorf("Set-Cookie %q on a request without the cookie", got)
	}
	s.refresh(t, refreshReq{body: `{"refresh_token":"` + rt + `"}`}).want(t, http.StatusUnauthorized, "SESSION_INVALID")
	// Again, with neither a live token nor a cookie: the token is refused.
	wantInvalidToken(t, s.call(t, meReq{method: http.MethodDelete, path: "/v1/sessions/current", token: tok}))
}

// TestSignOutExpiredToken: a browser signing out with an expired access token beside its cookie
// is signed out by the cookie: 204, the cookie cleared, and its refresh token refused after.
func TestSignOutExpiredToken(t *testing.T) {
	s := startRefreshServer(t)
	s.account(t, "exp@example.org")
	tok, _ := s.nativeTokens(t, "exp@example.org")
	expired := resignWith(t, tok, func(c map[string]any) {
		past := time.Now().Add(-time.Hour).Unix()
		c["iat"], c["nbf"], c["auth_time"], c["exp"] = past-900, past-900, past-900, past
	})
	wantInvalidToken(t, s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: expired}))

	cookie := s.webSession(t, "exp-web@example.org")
	out := s.call(t, meReq{method: http.MethodDelete, path: "/v1/sessions/current", token: expired, cookie: cookie, origin: webOrigin})
	out.want(t, http.StatusNoContent, "")
	if got := out.header.Values("Set-Cookie"); len(got) != 1 || !clearedCookie.MatchString(got[0]) {
		t.Errorf("Set-Cookie %q, want the cleared cookie", got)
	}
	s.refresh(t, refreshReq{cookie: cookie, origin: webOrigin}).want(t, http.StatusUnauthorized, "SESSION_INVALID")
}

// TestSuspendedAfterIssue: a full access token of an account suspended after it was issued, its
// sessions kept, is restricted from then on (SDD §8.1): GET /v1/me answers, PATCH /v1/me is
// ACCOUNT_RESTRICTED.
func TestSuspendedAfterIssue(t *testing.T) {
	s := startRefreshServer(t)
	id := s.account(t, "later@example.org")
	tok, _ := s.nativeTokens(t, "later@example.org")
	s.exec(t, "UPDATE accounts SET status = 'suspended', status_reason = 'admin_action' WHERE id = $1", id)
	me := s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: tok})
	me.want(t, http.StatusOK, "")
	if me.body["status"] != "suspended" {
		t.Errorf("me %s, want suspended", me.raw)
	}
	s.call(t, meReq{method: http.MethodPatch, path: "/v1/me", token: tok, body: `{"display_name":"X"}`}).want(t, http.StatusForbidden, "ACCOUNT_RESTRICTED")
	s.call(t, meReq{method: http.MethodDelete, path: "/v1/me/sessions", token: tok}).want(t, http.StatusForbidden, "ACCOUNT_RESTRICTED")
}

// TestSignOutCrossSite: a cookie sign-out from another client's origin signs nothing out, and
// still clears the cookie.
func TestSignOutCrossSite(t *testing.T) {
	s := startRefreshServer(t)
	cookie := s.webSession(t, "x@example.org")
	out := s.call(t, meReq{method: http.MethodDelete, path: "/v1/sessions/current", cookie: cookie, origin: secureOrigin})
	out.want(t, http.StatusForbidden, "ORIGIN_NOT_ALLOWED")
	if got := out.header.Values("Set-Cookie"); len(got) != 1 || !clearedCookie.MatchString(got[0]) {
		t.Errorf("Set-Cookie %q, want the cleared cookie", got)
	}
	s.refresh(t, refreshReq{cookie: cookie, origin: webOrigin}).want(t, http.StatusOK, "")
}

// TestForeignAudience: a token signed by the server's key for an audience that is not a
// client's is refused; the same claims with the real audience are accepted, so the forging is
// sound; no token at all is the bare challenge.
func TestForeignAudience(t *testing.T) {
	s := startRefreshServer(t)
	s.account(t, "aud@example.org")
	tok, _ := s.nativeTokens(t, "aud@example.org")
	s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: resign(t, tok, "example-native")}).want(t, http.StatusOK, "")
	wantInvalidToken(t, s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: resign(t, tok, "https://elsewhere.example")}))

	// Outside the contract's security requirement, so not checked against it.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.api+"/v1/me", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("WWW-Authenticate") != "Bearer" {
		t.Errorf("no token: %d, WWW-Authenticate %q; want 401, Bearer", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}

// resign returns tok's header and claims with aud set to aud, signed with the example's RS256
// key, the active one (a public test key: testdata/example/README.md).
func resign(t *testing.T, tok, aud string) string {
	t.Helper()
	return resignWith(t, tok, func(c map[string]any) { c["aud"] = aud })
}

// resignWith returns tok's header and claims as edit leaves them, signed as resign signs.
func resignWith(t *testing.T, tok string, edit func(map[string]any)) string {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatal("not a JWS")
	}
	var header map[string]any
	if raw, err := base64.RawURLEncoding.DecodeString(parts[0]); err != nil || json.Unmarshal(raw, &header) != nil || header["alg"] != "RS256" {
		t.Fatalf("header %s: %v", parts[0], err)
	}
	c := claims(t, tok)
	edit(c)
	payload, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	der, err := os.ReadFile("testdata/example/secrets/signing/rs256.pem") // serve tests run from the repository root
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(der)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	input := parts[0] + "." + base64.RawURLEncoding.EncodeToString(payload)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key.(*rsa.PrivateKey), crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

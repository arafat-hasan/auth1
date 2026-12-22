package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/arafat-hasan/auth1/internal/testing/apitest"
	"github.com/arafat-hasan/auth1/internal/testing/assertiontest"
	"github.com/arafat-hasan/auth1/internal/testing/redistest"
)

// The introspection callers: gateway holds tokens:introspect; notifier does not.
const (
	introGateway  = "spiffe://cluster.local/ns/test/sa/gateway"
	introNotifier = "spiffe://cluster.local/ns/test/sa/notifier"
)

// inactive is the one inactive answer, byte for byte.
const inactive = "{\"active\":false}\n"

// startIntrospectServer is the client-credentials server (its client reports holds
// tokens:introspect) with the two mesh callers added.
func startIntrospectServer(t *testing.T) ccServer {
	t.Helper()
	c := assertiontest.NewClient(t, "reports", "ES256")
	keys := filepath.Join(t.TempDir(), "reports.jwks.json")
	if err := os.WriteFile(keys, c.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	edit := func(t *testing.T, cfg string) string {
		t.Helper()
		out := withClientCredentials(keys)(t, cfg)
		const line = "  callers:\n"
		if !strings.Contains(out, line) {
			t.Fatalf("no %q; update the test", line)
		}
		return strings.Replace(out, line, line+
			"    - identity: "+introGateway+"\n      scopes: [tokens:introspect]\n"+
			"    - identity: "+introNotifier+"\n      scopes: [delivery:resolve]\n", 1)
	}
	rds := redistest.NewServer(t)
	s := startRegServerFull(t, edit, nil,
		"AUTH1_REDIS_ADDRESS="+rds.Addr(),
		"AUTH1_RATE_LIMITS_REGISTRATION_IP_LIMIT=100", "AUTH1_RATE_LIMITS_SIGN_IN_IP_LIMIT=1000",
		"AUTH1_RATE_LIMITS_SEND_IP_LIMIT=100", "AUTH1_RATE_LIMITS_VERIFY_IP_LIMIT=100")
	waitReady(t, s.api, http.StatusOK, "ok", 10*time.Second)
	return ccServer{signInServer: signInServer{regServer: s, redis: rds}, client: c}
}

// introspectAs posts token to /v1/introspect as the mesh identity, or with the bearer token when
// as starts with "Bearer ", and checks the exchange against the contract.
func (s ccServer) introspectAs(t *testing.T, as, token string) answer {
	t.Helper()
	form := url.Values{"token": {token}}.Encode()
	build := func(base string) *http.Request {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/v1/introspect", strings.NewReader(form))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if tok, ok := strings.CutPrefix(as, "Bearer "); ok {
			req.Header.Set("Authorization", "Bearer "+tok)
		} else {
			req.Header.Set("X-Forwarded-Client-Cert", "Hash=abc;URI="+as)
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
	if err := json.Unmarshal(raw, &a.body); err != nil {
		t.Fatalf("introspect: body %s: %v", raw, err)
	}
	return a
}

// wantInactive fails unless a is exactly the inactive answer with Cache-Control: no-store.
func (a answer) wantInactive(t *testing.T, what string) {
	t.Helper()
	if a.status != http.StatusOK || string(a.raw) != inactive || a.header.Get("Cache-Control") != "no-store" {
		t.Errorf("%s: %d %q, Cache-Control %q; want 200 %q no-store", what, a.status, a.raw, a.header.Get("Cache-Control"), inactive)
	}
}

// webSignIn registers email, signs it in on web and returns the account, the access token and
// the refresh cookie.
func (s ccServer) webSignIn(t *testing.T, email string) (uuid.UUID, string, string) {
	t.Helper()
	id := s.account(t, email)
	a := s.signIn(t, "web", email, regPassword, "")
	a.want(t, http.StatusOK, "")
	tok, _ := a.body["access_token"].(string)
	cookie := a.cookie("__Secure-auth1_rt")
	if tok == "" || cookie == "" {
		t.Fatalf("sign-in answer %s without a token or cookie", a.raw)
	}
	return id, tok, cookie
}

// serviceToken is a service token of reports holding tokens:introspect.
func (s ccServer) serviceToken(t *testing.T) string {
	t.Helper()
	form := assertionForm(s.client.Mint(t, tokenEndpoint, time.Now()))
	form.Set("scope", "tokens:introspect")
	a := s.token(t, form)
	a.want(t, http.StatusOK, "")
	return a.body["access_token"].(string)
}

// forgeClaims re-signs token with the example's active key (rs256.pem) with the claims in set
// replaced.
func forgeClaims(t *testing.T, token string, set map[string]any) string {
	t.Helper()
	parts := strings.Split(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	maps.Copy(c, set)
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	// serve may have changed the directory; the repository is two up from this file.
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	pemBytes, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "testdata/example/secrets/signing/rs256.pem")) //nolint:gosec // the repository's test key
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	h := jws.NewHeaders()
	for k, v := range map[string]any{"kid": header(t, token)["kid"], "typ": "at+jwt"} {
		if err := h.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	out, err := jws.Sign(body, jws.WithKey(jwa.RS256(), key, jws.WithProtectedHeaders(h)))
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// TestIntrospectT24: a caller that is not the token's audience gets active true (the audience is
// not compared with the caller); a token whose aud is neither a client's nor the self audience,
// though signed by auth1's own key, is inactive. A service token is inactive too; a caller
// without the scope is refused; each answer is counted.
func TestIntrospectT24(t *testing.T) {
	s := startIntrospectServer(t)
	id, tok, _ := s.webSignIn(t, "t24@example.org")
	c := claims(t, tok)

	for _, as := range []string{introGateway, "Bearer " + s.serviceToken(t)} {
		a := s.introspectAs(t, as, tok)
		if a.status != http.StatusOK || a.header.Get("Cache-Control") != "no-store" || a.body["active"] != true {
			t.Fatalf("as %.30s: %d %s, Cache-Control %q; want active", as, a.status, a.raw, a.header.Get("Cache-Control"))
		}
		var keys []string
		for k := range a.body {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if want := []string{"active", "amr", "aud", "client_id", "exp", "iat", "jti", "roles", "sid", "status", "sub"}; !slices.Equal(keys, want) {
			t.Errorf("fields %v, want %v", keys, want)
		}
		if a.body["sub"] != id.String() || a.body["aud"] != "example-web" || a.body["client_id"] != "web" ||
			a.body["status"] != "active" || a.body["sid"] != c["sid"] || a.body["jti"] != c["jti"] ||
			a.body["exp"] != c["exp"] || a.body["iat"] != c["iat"] {
			t.Errorf("answer %s; token claims %v", a.raw, c)
		}
	}

	s.introspectAs(t, introGateway, forgeClaims(t, tok, map[string]any{"aud": "https://elsewhere.example.com"})).wantInactive(t, "foreign audience")
	s.introspectAs(t, introGateway, s.serviceToken(t)).wantInactive(t, "service token")

	nope := s.introspectAs(t, introNotifier, tok)
	nope.want(t, http.StatusForbidden, "CALLER_NOT_ALLOWED")

	_, body := get(t, s.metrics+"/metrics")
	if !counted(body, "auth1_introspections_total{", `active="true"`, `caller="`+introGateway+`"`) ||
		!counted(body, "auth1_introspections_total{", `active="false"`, `caller="`+introGateway+`"`) {
		t.Errorf("introspections not counted by caller and active:\n%s", body)
	}
	if counted(body, "auth1_introspections_total{", `caller="`+introNotifier+`"`) {
		t.Errorf("a refused call is counted:\n%s", body)
	}
}

// counted reports whether body has a series with prefix and every one of labels.
func counted(body, prefix string, labels ...string) bool {
	for _, line := range strings.Split(body, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		all := true
		for _, l := range labels {
			all = all && strings.Contains(line, l)
		}
		if all {
			return true
		}
	}
	return false
}

// TestIntrospectT8: a banned account's tokens report status banned: the full token issued before
// the ban, with its own roles, and the restricted token a refresh returns after it.
func TestIntrospectT8(t *testing.T) {
	s := startIntrospectServer(t)
	id, tok, cookie := s.webSignIn(t, "t8i@example.org")
	s.exec(t, "UPDATE accounts SET status = 'banned', status_reason = 'abuse', status_changed_at = now() WHERE id = $1", id)

	a := s.introspectAs(t, introGateway, tok)
	if a.body["active"] != true || a.body["status"] != "banned" || a.body["aud"] != "example-web" {
		t.Errorf("full token after the ban: %s; want active, banned, aud example-web", a.raw)
	}
	if roles, _ := a.body["roles"].([]any); len(roles) != 1 || roles[0] != "user" {
		t.Errorf("roles %v, want the token's [user]", a.body["roles"])
	}

	r := s.refresh(t, refreshReq{cookie: cookie, origin: webOrigin})
	r.want(t, http.StatusOK, "")
	b := s.introspectAs(t, introGateway, r.body["access_token"].(string))
	if b.body["active"] != true || b.body["status"] != "banned" || b.body["aud"] != exampleIssuer {
		t.Errorf("restricted token: %s; want active, banned, the self audience", b.raw)
	}
	if roles, ok := b.body["roles"].([]any); !ok || len(roles) != 0 {
		t.Errorf("restricted roles %v, want []", b.body["roles"])
	}
}

// TestIntrospectRevoked: once its session is revoked, a token that still verifies answers only
// {"active":false}, the same bytes as a forged one; so do a token naming no session and a deleted
// account's token. A token in the query string is refused.
func TestIntrospectRevoked(t *testing.T) {
	s := startIntrospectServer(t)
	_, tok, _ := s.webSignIn(t, "revoked@example.org")
	if a := s.introspectAs(t, introGateway, tok); a.body["active"] != true {
		t.Fatalf("before revocation: %s", a.raw)
	}
	s.introspectAs(t, introGateway, forgeClaims(t, tok, map[string]any{"sid": uuid.New().String()})).
		wantInactive(t, "unknown session")
	s.exec(t, "UPDATE sessions SET revoked_at = now(), revoke_reason = 'operator' WHERE id = $1", claims(t, tok)["sid"])
	s.introspectAs(t, introGateway, tok).wantInactive(t, "revoked session")
	s.introspectAs(t, introGateway, "forged").wantInactive(t, "forged token")

	id, del, _ := s.webSignIn(t, "deleted@example.org")
	s.exec(t, "UPDATE accounts SET status = 'deleted', status_reason = NULL, status_changed_at = now() WHERE id = $1", id)
	s.introspectAs(t, introGateway, del).wantInactive(t, "deleted account")

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.api+"/v1/introspect?token="+url.QueryEscape(del), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-Client-Cert", "Hash=abc;URI="+introGateway)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("token in the query string: status %d, want 422", resp.StatusCode)
	}
}

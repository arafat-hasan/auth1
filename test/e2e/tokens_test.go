//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/json"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/arafat-hasan/auth1/internal/http/gen"
)

// issuer is http.issuer, which is also the self audience of restricted tokens.
const issuer = "http://localhost:8080"

// accepts reports how a relying service with the audience, which has auth1's published keys and
// nothing else, judges the token.
func (c *client) accepts(token, audience string) error {
	c.Helper()
	body, status, err := fetch(c.Context(), c.on.url()+"/.well-known/jwks.json")
	if err != nil || status != http.StatusOK {
		c.Fatalf("JWKS: %d %v", status, err)
	}
	keys, err := jwk.Parse([]byte(body))
	if err != nil {
		c.Fatal(err)
	}
	_, err = jwt.Parse([]byte(token), jwt.WithKeySet(keys), jwt.WithIssuer(issuer), jwt.WithAudience(audience))
	return err
}

// TestT8Banned: a banned account's refresh gives tokens for the self audience, which a relying
// service's audience check refuses, and introspection says that the account is banned.
func TestT8Banned(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(false)
	if err := c.accepts(p.token, "example-native"); err != nil {
		t.Fatalf("the relying service refuses an active account's token: %v", err)
	}
	c.setStatus(p.id, "banned").want(http.StatusOK, "")

	a := c.refresh(p.refresh).want(http.StatusOK, "")
	token := a.str("access_token")
	if err := c.accepts(token, "example-native"); err == nil {
		t.Error("the relying service accepts a banned account's token")
	}
	if err := c.accepts(token, issuer); err != nil {
		t.Errorf("the token is not one for auth1 itself: %v", err)
	}
	if got := roles(t, token); len(got) != 0 || a.str("account_status") != "banned" {
		t.Errorf("roles %v, status %s; want none, banned", got, a.str("account_status"))
	}
	for name, tok := range map[string]string{"from before": p.token, "refreshed": token} {
		if in := c.introspect(tok); in.body["active"] != true || in.body["status"] != "banned" {
			t.Errorf("the token %s: %s; want active, banned", name, in.raw)
		}
	}
}

// TestT14RefreshReuse: a rotated refresh token gives the same successor inside the grace window and
// revokes the session after it; and the job leaves no successor older than the window.
func TestT14RefreshReuse(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(false)
	old := c.signIn("web", p).want(http.StatusOK, "").cookie(refreshCookie)
	first := c.refreshCookie(old).want(http.StatusOK, "").cookie(refreshCookie)
	again := c.refreshCookie(old).want(http.StatusOK, "").cookie(refreshCookie)
	if first == "" || first == old || again != first {
		t.Fatal("inside the window the rotated token does not give the same new successor")
	}
	hash := func(token string) []byte { h := sha256.Sum256([]byte(token)); return h[:] }
	c.exec("UPDATE refresh_tokens SET rotated_at = rotated_at - interval '1 minute' WHERE token_hash = $1", hash(old))
	c.refreshCookie(old).want(http.StatusUnauthorized, "SESSION_INVALID")
	c.refreshCookie(first).want(http.StatusUnauthorized, "SESSION_INVALID") // the whole session

	c.refresh(p.refresh).want(http.StatusOK, "")
	const kept = "SELECT count(*) FROM refresh_tokens WHERE token_hash = $1 AND successor_enc IS NOT NULL"
	if one[int](c, kept, hash(p.refresh)) != 1 {
		t.Fatal("no successor is kept inside the window")
	}
	// The window is 10 s and the job runs every 30 s.
	eventually(t, time.Minute, "the successor erased by the job", func() bool { return one[int](c, kept, hash(p.refresh)) == 0 })
}

// TestT15KeyPromotion: a key promoted before it has been published for min_publish_before_use signs
// on no replica, nor after a restart; once it has, every replica signs with it.
func TestT15KeyPromotion(t *testing.T) {
	t.Parallel()
	s.replicaB.Lock()
	defer s.replicaB.Unlock()
	c := newClient(t)
	replicas := []*replica{s.a, s.b}
	p := c.register(false)
	current, err := keyID("rs256.pem")
	if err != nil {
		t.Fatal(err)
	}
	next, err := keyID("es256.pem")
	if err != nil {
		t.Fatal(err)
	}
	signer := func(r *replica) string {
		msg, err := jws.Parse([]byte(c.at(r).signIn("native", p).want(http.StatusOK, "").str("access_token")))
		if err != nil {
			t.Fatal(err)
		}
		kid, _ := msg.Signatures()[0].ProtectedHeaders().KeyID()
		return kid
	}
	c.exec("UPDATE signing_keys SET first_published_at = now(), activated_at = NULL WHERE kid = $1", next)

	keyring := filepath.Join(s.dir, "secrets", "signing", "keyring.yaml")
	original, err := os.ReadFile(keyring) //nolint:gosec // the stack's own file
	if err != nil {
		t.Fatal(err)
	}
	// By rename, so that no replica reads half a file.
	write := func(content string) {
		if err := os.WriteFile(keyring+".new", []byte(content), 0o644); err != nil { //nolint:gosec // read in the containers
			t.Fatal(err)
		}
		if err := os.Rename(keyring+".new", keyring); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { write(string(original)) })
	promoted := strings.NewReplacer("state: active", "state: retired", "state: next", "state: active").Replace(string(original))
	write(promoted)

	refused := func(r *replica) {
		t.Helper()
		// The keyring is read every 30 s.
		eventually(t, time.Minute, r.service+" refusing the promotion", func() bool { return c.at(r).metric("auth1_signing_key_problem", `problem="not_promotable"`) == "1" })
		if kid := signer(r); kid != current {
			t.Errorf("%s signs with %s; want %s, the key before", r.service, kid, current)
		}
	}
	for _, r := range replicas {
		refused(r)
	}
	mustCompose(t, "restart", s.b.service)
	if err := s.locate(t.Context(), s.b); err != nil {
		t.Fatal(err)
	}
	refused(s.b)

	c.exec("UPDATE signing_keys SET first_published_at = now() - interval '16 minutes' WHERE kid = $1", next)
	for _, r := range replicas {
		eventually(t, time.Minute, r.service+" signing with the promoted key", func() bool { return signer(r) == next })
	}
}

// resign returns the token with changes to its claims, signed with the stack's own key.
func resign(t *testing.T, token string, changes obj) string {
	t.Helper()
	msg, err := jws.Parse([]byte(token))
	if err != nil {
		t.Fatal(err)
	}
	headers := msg.Signatures()[0].ProtectedHeaders()
	kid, _ := headers.KeyID()
	alg, file := jwa.RS256(), "rs256.pem"
	if es, err := keyID("es256.pem"); err == nil && es == kid {
		alg, file = jwa.ES256(), "es256.pem"
	}
	key, err := signingKey(file)
	if err != nil {
		t.Fatal(err)
	}
	c := claims(t, token)
	maps.Copy(c, changes)
	payload, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jws.Sign(payload, jws.WithKey(alg, key, jws.WithProtectedHeaders(headers)))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

// TestT24IntrospectionAudience: the audience is not compared with the caller; but a token for no
// client and not for auth1 itself is not active, well signed as it is.
func TestT24IntrospectionAudience(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(false)
	in := c.introspect(p.token)
	if in.body["active"] != true || in.body["aud"] != "example-native" {
		t.Errorf("%s; want active, for a service that is not the caller", in.raw)
	}
	// Signed again with nothing changed it is active, so the audience alone makes the next inactive.
	if in := c.introspect(resign(t, p.token, nil)); in.body["active"] != true {
		t.Fatalf("the token signed again: %s", in.raw)
	}
	in = c.introspect(resign(t, p.token, obj{"aud": "https://elsewhere.example.com"}))
	if string(in.raw) != `{"active":false}`+"\n" && string(in.raw) != `{"active":false}` {
		t.Errorf("a token for nobody: %s; want inactive and no more", in.raw)
	}
}

// TestT28RestrictedToken: a restricted token is accepted on GET /v1/me, the session list, revoking a
// session and sign-out, and refused on every other operation that takes an access token.
func TestT28RestrictedToken(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(false)
	c.setStatus(p.id, "suspended").want(http.StatusOK, "")
	other := claims(t, p.token)["sid"].(string)
	token := c.signIn("native", p).want(http.StatusOK, "").str("access_token")

	accepted := map[string]int{"getMe": http.StatusOK, "listMySessions": http.StatusOK,
		"revokeMySession": http.StatusNoContent, "signOut": http.StatusNoContent}
	refused := 0
	for id, op := range gen.Operations {
		if !op.IsBearer() || accepted[id] != 0 {
			continue
		}
		refused++
		// The token is judged before the body, which is therefore not the operation's.
		a := c.do(call{method: op.Method, path: strings.NewReplacer("{flowId}", other, "{sessionId}", other).Replace(op.Path),
			token: token, body: obj{}, malformed: true})
		if a.status != http.StatusForbidden || a.body["code"] != "ACCOUNT_RESTRICTED" {
			t.Errorf("%s: %d %s; want ACCOUNT_RESTRICTED", id, a.status, a.raw)
		}
	}
	if refused < 10 {
		t.Errorf("only %d operations were tried", refused)
	}
	for _, id := range []string{"getMe", "listMySessions", "revokeMySession", "signOut"} { // signing out last
		op := gen.Operations[id]
		c.me(op.Method, strings.ReplaceAll(op.Path, "{sessionId}", other), token, nil).want(accepted[id], "")
	}
	c.me(http.MethodGet, "/v1/me", token, nil).want(http.StatusUnauthorized, "TOKEN_INVALID")
}

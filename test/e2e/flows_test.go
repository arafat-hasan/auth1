//go:build e2e

package e2e

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/domain/mfa"
)

// person is somebody with an account. No two have an identifier in common.
type person struct {
	email, phone, password string
	id                     string // the account's
	token, refresh         string // of the last sign-in on a body client
}

const password = "correct-horse-battery-staple"

var phones atomic.Int64

func init() {
	// A run against a kept stack must not meet the numbers of the last one.
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	phones.Store(n.Int64())
}

func newPhone() string { return fmt.Sprintf("+447400%06d", phones.Add(1)%1_000_000) }

func newPerson() *person {
	return &person{email: "p" + random(6) + "@example.org", phone: newPhone(), password: password}
}

// registration is one in progress.
type registration struct{ flow, handle string }

// start starts a registration on the client with the person's email and, with phone, phone.
func (c *client) start(on string, p *person, phone bool) registration {
	c.Helper()
	ids := obj{"email": p.email}
	if phone {
		ids["phone"] = p.phone
	}
	a := c.startWith(on, p, ids).want(http.StatusCreated, "")
	return registration{flow: a.str("flow_id"), handle: a.str("handle")}
}

func (c *client) startWith(on string, p *person, identifiers obj) answer {
	c.Helper()
	return c.post("/v1/registrations", obj{"client_id": on, "display_name": "Person", "locale": "en",
		"identifiers": identifiers, "password": p.password})
}

func (c *client) verify(r registration, typ, code string) answer {
	c.Helper()
	return c.post("/v1/registrations/"+r.flow+"/verify", obj{"handle": r.handle, "identifier_type": typ, "code": code})
}

// verifyAll verifies the email and, with phone, the phone by the codes sent.
func (c *client) verifyAll(r registration, p *person, phone bool) {
	c.Helper()
	c.verify(r, "email", c.code(p.email, "auth.email_verification_code")).want(http.StatusOK, "")
	if phone {
		c.verify(r, "phone", c.code(p.phone, "auth.phone_verification_code")).want(http.StatusOK, "")
	}
}

func (c *client) complete(r registration) answer {
	c.Helper()
	return c.post("/v1/registrations/"+r.flow+"/complete", obj{"handle": r.handle})
}

// register gives a new person an active account on the native client, with a verified email and,
// with phone, a verified phone, signed in there. The messages of the registration are made old, so
// that the next to the same address may go.
func (c *client) register(phone bool) *person {
	c.Helper()
	p := newPerson()
	c.registerAs(p, phone)
	return p
}

func (c *client) registerAs(p *person, phone bool) {
	c.Helper()
	r := c.start("native", p, phone)
	c.verifyAll(r, p, phone)
	p.signedIn(c.complete(r).want(http.StatusOK, ""))
	c.ageSends(r.flow)
}

// signedIn keeps the tokens and account of an answer with tokens in the body.
func (p *person) signedIn(a answer) {
	a.t.Helper()
	p.token, p.refresh = a.str("access_token"), a.str("refresh_token")
	p.id = claims(a.t, p.token)["sub"].(string)
}

// signIn signs in with the email and password.
func (c *client) signIn(on string, p *person) answer {
	c.Helper()
	return c.signInFrom(on, p.email, p.password, "")
}

// signInFrom is a sign-in from the browser with the device cookie device, if any.
func (c *client) signInFrom(on, email, password, device string) answer {
	c.Helper()
	q := call{method: http.MethodPost, path: "/v1/sessions", body: obj{"client_id": on,
		"identifier": obj{"type": "email", "value": email}, "password": password}}
	if device != "" {
		q.cookies = map[string]string{deviceCookie: device}
	}
	return c.do(q)
}

// step signs in on the client to the second step it must have, and returns the step's handle.
func (c *client) step(on string, p *person, code string) string {
	c.Helper()
	return c.signIn(on, p).want(http.StatusAccepted, code).str("handle")
}

func (c *client) secondFactor(handle string, factor obj) answer {
	c.Helper()
	return c.post("/v1/sessions/mfa", obj{"handle": handle, "second_factor": factor})
}

func (c *client) refresh(token string) answer {
	c.Helper()
	return c.post("/v1/sessions/refresh", obj{"refresh_token": token})
}

func (c *client) refreshCookie(token string) answer {
	c.Helper()
	return c.do(call{method: http.MethodPost, path: "/v1/sessions/refresh", cookies: map[string]string{refreshCookie: token}})
}

// me calls an operation as the signed-in person.
func (c *client) me(method, path, token string, body obj) answer {
	c.Helper()
	return c.do(call{method: method, path: path, token: token, body: body})
}

func (c *client) confirmLink(token string) answer {
	c.Helper()
	return c.post("/v1/verification-links/confirm", obj{"token": token})
}

// service calls an operation as support, with a new idempotency key when it writes.
func (c *client) service(method, path string, body obj) answer {
	c.Helper()
	q := call{method: method, path: path, body: body, identity: support}
	if strings.HasPrefix(path, "/v1/accounts/") || path == "/v1/invitations" {
		q.key = random(8)
	}
	return c.do(q)
}

// setStatus moves the account to the status by account control.
func (c *client) setStatus(id, status string) answer {
	c.Helper()
	body := obj{"status": status}
	if status != "active" {
		body["reason_code"] = "admin_action"
	}
	return c.service(http.MethodPut, "/v1/accounts/"+id+"/status", body)
}

func (c *client) introspect(token string) answer {
	c.Helper()
	return c.do(call{method: http.MethodPost, path: "/v1/introspect", identity: support, form: map[string][]string{"token": {token}}}).
		want(http.StatusOK, "")
}

// authenticator is an authenticator app and the recovery codes kept beside it.
type authenticator struct {
	secret []byte
	last   int64 // the last step given: auth1 takes each once (I-19)
	codes  []string
}

func newAuthenticator(t *testing.T, secret string) *authenticator {
	t.Helper()
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	return &authenticator{secret: raw}
}

// totp returns a code not given before, waiting for the next one when it must: auth1 takes the step
// after the present one too.
func (a *authenticator) totp() string {
	step := max(a.last+1, mfa.Step(time.Now()))
	for step > mfa.Step(time.Now())+1 {
		time.Sleep(100 * time.Millisecond)
	}
	a.last = step
	return fmt.Sprintf("%06d", mfa.Code(a.secret, step, 6))
}

// wrong returns a code that no step near now has.
func (a *authenticator) wrong() string {
	for n := 0; ; n++ {
		code := fmt.Sprintf("%06d", n)
		if _, ok := mfa.Match(a.secret, []byte(code), time.Now(), 5); !ok {
			return code
		}
	}
}

func (a *authenticator) recovery() string {
	code := a.codes[0]
	a.codes = a.codes[1:]
	return code
}

func totp(code string) obj     { return obj{"totp": code} }
func recovery(code string) obj { return obj{"recovery_code": code} }

// proof is a sensitive operation's body: the password, the second factor if any, and more.
func proof(password string, factor obj, more obj) obj {
	body := obj{"current_password": password}
	if factor != nil {
		body["second_factor"] = factor
	}
	for k, v := range more {
		body[k] = v
	}
	return body
}

// enable turns TOTP on for the person signed in.
func (c *client) enable(p *person) *authenticator {
	c.Helper()
	a := newAuthenticator(c.T, c.me(http.MethodPost, "/v1/me/totp", p.token, proof(p.password, nil, nil)).want(http.StatusOK, "").str("secret"))
	a.codes = c.me(http.MethodPost, "/v1/me/totp/confirm", p.token, obj{"code": a.totp()}).want(http.StatusOK, "").strs("recovery_codes")
	return a
}

// enrol passes a forced enrolment.
func (c *client) enrol(handle string) (*authenticator, answer) {
	c.Helper()
	a := newAuthenticator(c.T, c.post("/v1/sessions/mfa/enrolment", obj{"handle": handle}).want(http.StatusOK, "").str("secret"))
	done := c.post("/v1/sessions/mfa/enrolment/confirm", obj{"handle": handle, "code": a.totp()}).want(http.StatusOK, "")
	a.codes = done.strs("recovery_codes")
	return a, done
}

// reset asks for a password reset and starts it, and returns the link's token and the start.
func (c *client) reset(email string) (string, answer) {
	c.Helper()
	c.post("/v1/password-resets", obj{"client_id": "web", "value": email}).want(http.StatusAccepted, "")
	token := c.link(email, "auth.password_reset_link")
	return token, c.post("/v1/password-resets/start", obj{"token": token}).want(http.StatusOK, "")
}

func (c *client) completeReset(flow, token, password string, more obj) answer {
	c.Helper()
	body := obj{"token": token, "new_password": password}
	for k, v := range more {
		body[k] = v
	}
	return c.post("/v1/password-resets/"+flow+"/complete", body)
}

// claims decodes the token's claims without checking it.
func claims(t *testing.T, token string) obj {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("the access token has %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	var out obj
	if err == nil {
		err = json.Unmarshal(raw, &out)
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// exec runs a statement for set-up, and fails unless it changed a row.
func (c *client) exec(query string, args ...any) {
	c.Helper()
	res, err := s.db.ExecContext(c.Context(), query, args...)
	if err != nil {
		c.Fatal(err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		c.Fatalf("%s: %d rows, %v; want some", query, n, err)
	}
}

// one reads one value.
func one[T any](c *client, query string, args ...any) T {
	c.Helper()
	var v T
	if err := s.db.QueryRowContext(c.Context(), query, args...).Scan(&v); err != nil {
		c.Fatalf("%s: %v", query, err)
	}
	return v
}

// accountOf returns the account of a flow.
func (c *client) accountOf(flow string) string {
	c.Helper()
	return one[string](c, "SELECT account_id FROM flows WHERE id = $1", flow)
}

// sent counts the messages written for the account.
func (c *client) sent(account string) int {
	c.Helper()
	return one[int](c, "SELECT count(*) FROM outbox WHERE destination = 'delivery' AND subject = $1", account)
}

// ageSends makes the messages sent to the flow's addresses five minutes older, so that the next may
// go at once (L-7: one a minute).
func (c *client) ageSends(flow string) {
	c.Helper()
	c.age("flow_id = $1", flow)
}

// ageAccount is ageSends for every flow of the account.
func (c *client) ageAccount(account string) {
	c.Helper()
	c.age("flow_id IN (SELECT id FROM flows WHERE account_id = $1)", account)
}

func (c *client) age(challenges, id string) {
	c.Helper()
	to := "target_bidx IN (SELECT target_bidx FROM challenges WHERE " + challenges + ")"
	c.exec("UPDATE challenge_sends SET sent_at = sent_at - interval '5 minutes' WHERE "+to, id)
	c.exec("UPDATE challenges SET last_sent_at = last_sent_at - interval '5 minutes' WHERE last_sent_at IS NOT NULL AND "+to, id)
}

// metric returns the value of the replica's first series of the metric with the label.
func (c *client) metric(name, label string) string {
	c.Helper()
	body, status, err := fetch(c.Context(), c.on.metrics.Load().(string)+"/metrics")
	if err != nil || status != http.StatusOK {
		c.Fatalf("metrics: %d %v", status, err)
	}
	for line := range strings.Lines(body) {
		if series, value, ok := strings.Cut(strings.TrimSpace(line), "} "); ok && strings.HasPrefix(series, name+"{") && strings.Contains(series, label) {
			return value
		}
	}
	c.Fatalf("no series of %s with %s", name, label)
	return ""
}

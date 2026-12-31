//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	amqp "github.com/rabbitmq/amqp091-go"

	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

// The places of T-9.
const (
	inOutbox   = "outbox"
	inAudit    = "audit"
	inEvents   = "events on the broker"
	inRequests = "delivery requests received"
	inLogs     = "container logs"
)

// mark is a part of a made-up value that nothing else has. It has upper case in it nowhere, so that
// folding does not change it.
func mark() string { return "x" + random(8) + "x" }

// traced is a person whose identifiers are typed otherwise than auth1 keeps them, and whose every
// value can be told from any other.
type traced struct {
	*person
	rawEmail, rawPhone, name string
}

func newTraced() *traced {
	m := mark()
	number := newPhone()
	return &traced{
		person:   &person{email: m + "@example.org", phone: number, password: `Pa"ss & <` + mark() + `> é`},
		rawEmail: strings.ToUpper(m[:3]) + m[3:] + "@Example.ORG",
		rawPhone: number[:3] + " " + number[3:7] + " (" + number[7:10] + ") " + number[10:],
		name:     "Ada " + mark(),
	}
}

// registerTraced starts a registration on the client with the identifiers as the person typed them.
func (c *client) registerTraced(on string, p *traced) registration {
	c.Helper()
	a := c.post("/v1/registrations", obj{"client_id": on, "display_name": p.name, "locale": "en",
		"identifiers": obj{"email": p.rawEmail, "phone": p.rawPhone}, "password": p.password}).want(http.StatusCreated, "")
	return registration{flow: a.str("flow_id"), handle: a.str("handle")}
}

// TestT9NothingLeaks: no identifier, raw or normalised, and no password, code, link token, handle,
// TOTP secret, recovery code or token of registrations, sign-ins, resets and changes appears in an
// outbox row, an event on the broker, a delivery request as it was received, an audit row or a line
// of any container's log. What to look for is what the client sent and got (vault). A value planted
// in each place shows that the search reads it, and each value is found in a text that has it.
func TestT9NothingLeaks(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	c.seen = newVault()
	accounts := drive(c)

	// Everything written about them has been sent and has arrived.
	eventually(t, 2*sendLimit, "every row of the outbox published", func() bool {
		return one[int](c, "SELECT count(*) FROM outbox WHERE subject = ANY($1) AND published_at IS NULL", accounts) == 0
	})
	events := one[int](c, "SELECT count(*) FROM outbox WHERE destination = 'event' AND subject = ANY($1)", accounts)
	eventually(t, sendLimit, "every event at the consumer", func() bool {
		n := 0
		for _, id := range accounts {
			n += len(s.events.of(t, id))
		}
		return n >= events
	})
	planted := plant(c)

	var places map[string][]string
	eventually(t, sendLimit, "what was planted, and every request, in what is searched", func() bool {
		places = search(c)
		for place, value := range planted {
			if !strings.Contains(strings.Join(places[place], "\n"), value) {
				t.Logf("no %s in the %s yet", value, place)
				return false
			}
		}
		logs := strings.Join(places[inLogs], "\n")
		return !slices.ContainsFunc(c.seen.requests, func(id string) bool { return id == "" || !strings.Contains(logs, id) })
	})
	complete(c, accounts, places)

	// The controls. What was planted is found, where it was planted and nowhere else.
	for place, value := range planted {
		v := newVault()
		v.add("planted", value)
		if hits := find(v.needles(), places); !slices.Equal(hits, []string{place + ": planted"}) {
			t.Errorf("planted in the %s; found in %q", place, hits)
		}
	}
	// Every value is found in a text that has it: as JSON, in a line of text, and as the bytes that it
	// is or stands for, the way a logger writes them.
	for value, what := range c.seen.secrets {
		v := newVault()
		v.add(what, value)
		texts := []string{string(mustJSON(t, obj{"x": value})), "2026-01-01T00:00:00Z error: " + value + ".", "value=" + strings.ToUpper(value)}
		for _, b := range append(decoded(value), []byte(value)) {
			texts = append(texts, fmt.Sprintf("value=%x", b), string(mustJSON(t, obj{"x": b})))
		}
		for _, text := range texts {
			if len(find(v.needles(), map[string][]string{"text": {text}})) == 0 {
				t.Errorf("%s is not found in %s", what, text)
			}
		}
	}
	// The vault has every kind of secret.
	kinds := slices.Sorted(maps.Keys(c.seen.kinds))
	for _, kind := range []string{"sent email", "sent phone", "sent value", "sent password", "sent new_password", "sent current_password",
		"sent display_name", "sent new_email", "sent new_phone", "sent handle", "sent code", "sent token", "sent totp", "sent recovery_code",
		"answered secret", "answered otpauth_uri", "answered recovery_codes", "answered access_token", "answered refresh_token",
		"sent refresh_token", "set the cookie " + refreshCookie, "set the cookie " + deviceCookie, " link", "auth.sign_in_code code"} {
		if !slices.ContainsFunc(kinds, func(k string) bool { return strings.HasSuffix(k, kind) }) {
			t.Errorf("nothing to look for is %q; have %q", kind, kinds)
		}
	}

	for _, hit := range find(c.seen.needles(), places) {
		t.Errorf("found in the %s", hit)
	}
}

// drive takes people through every flow that handles an identifier or a secret, some of them
// refused, and returns their accounts.
func drive(c *client) (accounts []string) {
	c.Helper()
	emailOf := func(p *traced) obj { return obj{"type": "email", "value": p.rawEmail} }
	phoneOf := func(p *traced) obj { return obj{"type": "phone", "value": p.rawPhone} }
	signIn := func(on *client, client string, id obj, password string) answer {
		return on.post("/v1/sessions", obj{"client_id": client, "identifier": id, "password": password})
	}

	// Registering: with a wrong code and a resume, refused for a taken email, and with a resend.
	p := newTraced()
	r := c.registerTraced("native", p)
	accounts = append(accounts, c.accountOf(r.flow))
	first := c.code(p.email, "auth.email_verification_code")
	c.verify(r, "email", wrongCode(first)).want(http.StatusBadRequest, "CODE_INVALID")
	c.verify(r, "email", first).want(http.StatusOK, "")
	c.code(p.phone, "auth.phone_verification_code")
	c.ageSends(r.flow)
	c.post("/v1/registrations/resume", obj{"client_id": "native", "identifier": phoneOf(p)}).want(http.StatusAccepted, "")
	resumed := c.post("/v1/registrations/resume/verify", obj{"identifier": phoneOf(p), "code": c.code(p.phone, "auth.registration_resume")}).
		want(http.StatusOK, "")
	r.handle = resumed.str("handle")
	p.signedIn(c.complete(r).want(http.StatusOK, ""))
	c.ageSends(r.flow)
	taken := newTraced()
	taken.rawEmail = p.rawEmail
	c.post("/v1/registrations", obj{"client_id": "native", "display_name": taken.name, "locale": "en",
		"identifiers": obj{"email": p.rawEmail, "phone": taken.rawPhone}, "password": taken.password}).want(http.StatusConflict, "IDENTIFIER_TAKEN")

	q := newTraced()
	r = c.registerTraced("web", q)
	accounts = append(accounts, c.accountOf(r.flow))
	c.code(q.email, "auth.email_verification_code")
	c.ageSends(r.flow)
	c.post("/v1/registrations/"+r.flow+"/resend", obj{"handle": r.handle, "identifier_type": "email"}).want(http.StatusAccepted, "")
	c.verifyAll(r, q.person, true)
	c.complete(r).want(http.StatusOK, "")
	c.ageSends(r.flow)

	// Signing in: refused, by password, by cookie and by code. A value where none belongs, too.
	nobody := newTraced()
	signIn(c, "native", emailOf(nobody), nobody.password).want(http.StatusUnauthorized, "INVALID_CREDENTIALS")
	signIn(c, "native", emailOf(p), nobody.password).want(http.StatusUnauthorized, "INVALID_CREDENTIALS")
	signIn(c, "native", obj{"type": "phone", "value": "+44 " + nobody.rawEmail}, nobody.password).want(http.StatusUnauthorized, "INVALID_CREDENTIALS")
	p.signedIn(signIn(c, "native", emailOf(p), p.password).want(http.StatusOK, ""))
	for _, at := range []string{"/v1/me/sessions/" + nobody.email, "/v1/" + nobody.email, "/v1/me?email=" + nobody.email} {
		c.do(call{method: http.MethodDelete, path: at, token: p.token, malformed: true})
	}
	c.do(call{method: http.MethodPost, path: "/v1/sessions", malformed: true, body: obj{"client_id": nobody.email, "identifier": nobody.email, "password": 7}})
	c.do(call{method: http.MethodGet, path: "/v1/me", token: mark(), malformed: true})
	cookies := signIn(c, "web", emailOf(q), q.password).want(http.StatusOK, "")
	c.signInFrom("web", q.rawEmail, q.password, cookies.cookie(deviceCookie)).want(http.StatusOK, "")
	c.refreshCookie(cookies.cookie(refreshCookie)).want(http.StatusOK, "")
	handle := c.post("/v1/sessions/otp", obj{"client_id": "otp", "identifier": phoneOf(p)}).want(http.StatusAccepted, "").str("handle")
	c.post("/v1/sessions/otp/verify", obj{"handle": handle, "code": c.code(p.phone, "auth.sign_in_code")}).want(http.StatusOK, "")
	c.ageAccount(p.id)

	// Refreshing, and a refresh token used again.
	old := p.refresh
	p.signedIn(c.refresh(old).want(http.StatusOK, ""))
	c.exec("UPDATE refresh_tokens SET rotated_at = rotated_at - interval '1 hour' WHERE rotated_at IS NOT NULL AND session_id IN (SELECT id FROM sessions WHERE account_id = $1)", p.id)
	c.refresh(old).want(http.StatusUnauthorized, "SESSION_INVALID")
	p.signedIn(signIn(c, "native", emailOf(p), p.password).want(http.StatusOK, ""))

	// Reading and changing the account.
	c.introspect(p.token)
	c.me(http.MethodGet, "/v1/me", p.token, nil).want(http.StatusOK, "")
	c.me(http.MethodPatch, "/v1/me", p.token, obj{"display_name": "Grace " + mark()}).want(http.StatusOK, "")
	for _, id := range []obj{emailOf(p), phoneOf(p)} {
		c.service(http.MethodPost, "/v1/directory/accounts/search", obj{"identifier": id}).want(http.StatusOK, "")
	}
	c.record(p.id)
	next := `N"ew & ` + mark()
	c.me(http.MethodPost, "/v1/me/password", p.token, proof(nobody.password, nil, obj{"new_password": next})).want(http.StatusForbidden, "REAUTHENTICATION_REQUIRED")
	c.me(http.MethodPost, "/v1/me/password", p.token, proof(p.password, nil, obj{"new_password": p.rawEmail})).want(http.StatusUnprocessableEntity, "PASSWORD_REJECTED")
	c.me(http.MethodPost, "/v1/me/password", p.token, proof(p.password, nil, obj{"new_password": next})).want(http.StatusNoContent, "")
	p.password = next

	// An email change, a phone change and support's email change.
	moved := newTraced()
	c.me(http.MethodPost, "/v1/me/email-changes", p.token, proof(p.password, nil, obj{"new_email": moved.rawEmail})).want(http.StatusAccepted, "")
	c.confirmLink(c.link(p.email, "auth.email_change_confirm_old")).want(http.StatusOK, "")
	c.confirmLink(c.link(moved.email, "auth.email_change_confirm_new")).want(http.StatusOK, "")
	change := c.me(http.MethodPost, "/v1/me/phone-changes", p.token, proof(p.password, nil, obj{"new_phone": moved.rawPhone})).want(http.StatusAccepted, "")
	c.me(http.MethodPost, "/v1/me/phone-changes/"+change.str("flow_id")+"/verify", p.token,
		obj{"handle": change.str("handle"), "code": c.code(moved.phone, "auth.phone_change_code")}).want(http.StatusNoContent, "")
	p.email, p.rawEmail, p.phone, p.rawPhone = moved.email, moved.rawEmail, moved.phone, moved.rawPhone
	c.ageAccount(p.id)
	q.id = accounts[1]
	given := newTraced()
	c.service(http.MethodPost, "/v1/accounts/"+q.id+"/identifier-changes", obj{"client_id": "web", "identifier": emailOf(given)}).want(http.StatusAccepted, "")
	c.confirmLink(c.link(given.email, "auth.email_change_confirm_new")).want(http.StatusOK, "")
	q.email, q.rawEmail = given.email, given.rawEmail
	c.ageAccount(q.id)

	// Resets: by the link alone, with a code by SMS, and later with a recovery code.
	reset := func(on *client, p *traced, more func(flow string) obj) {
		c.Helper()
		on.post("/v1/password-resets", obj{"client_id": "web", "value": p.rawEmail}).want(http.StatusAccepted, "")
		token := on.link(p.email, "auth.password_reset_link")
		flow := on.post("/v1/password-resets/start", obj{"token": token}).want(http.StatusOK, "").str("flow_id")
		password := `Re"set & ` + mark()
		on.completeReset(flow, token, password, more(flow)).want(http.StatusNoContent, "")
		p.password = password
		c.ageAccount(p.id)
	}
	c.post("/v1/password-resets", obj{"client_id": "web", "value": nobody.rawEmail}).want(http.StatusAccepted, "")
	reset(c, q, func(string) obj { return nil })
	reset(c.at(s.policy), q, func(string) obj { return obj{"code": c.code(q.phone, "auth.password_reset_code")} })

	// MFA: turned on, a wrong code and a right one, a new app, new recovery codes.
	p.signedIn(signIn(c, "native", emailOf(p), p.password).want(http.StatusOK, ""))
	setup := c.me(http.MethodPost, "/v1/me/totp", p.token, proof(p.password, nil, nil)).want(http.StatusOK, "")
	app := newAuthenticator(c.T, setup.str("secret"))
	c.me(http.MethodPost, "/v1/me/totp/confirm", p.token, obj{"code": app.wrong()}).want(http.StatusBadRequest, "CODE_INVALID")
	app.codes = c.me(http.MethodPost, "/v1/me/totp/confirm", p.token, obj{"code": app.totp()}).want(http.StatusOK, "").strs("recovery_codes")
	step := c.step("native", p.person, "MFA_REQUIRED")
	c.secondFactor(step, totp(app.wrong())).want(http.StatusBadRequest, "CODE_INVALID")
	c.secondFactor(step, recovery("AAAAA-AAAAA")).want(http.StatusBadRequest, "CODE_INVALID")
	p.signedIn(c.secondFactor(step, recovery(app.recovery())).want(http.StatusOK, ""))
	replacement := c.me(http.MethodPost, "/v1/me/totp/replacement", p.token, proof(p.password, recovery(app.recovery()), nil)).want(http.StatusOK, "")
	fresh := newAuthenticator(c.T, replacement.str("secret"))
	fresh.last = app.last // a step is taken once, whichever app gave it
	c.me(http.MethodPost, "/v1/me/totp/replacement/"+replacement.str("flow_id")+"/confirm", p.token,
		obj{"handle": replacement.str("handle"), "code": fresh.totp()}).want(http.StatusNoContent, "")
	fresh.codes = c.me(http.MethodPost, "/v1/me/recovery-codes", p.token, proof(p.password, recovery(app.recovery()), nil)).want(http.StatusOK, "").strs("recovery_codes")
	reset(c, p, func(string) obj { return obj{"second_factor": recovery(fresh.recovery())} })
	p.signedIn(c.secondFactor(c.step("native", p.person, "MFA_REQUIRED"), totp(fresh.totp())).want(http.StatusOK, ""))

	// An invitation, accepted, and a sign-in that must enrol.
	invited := newTraced()
	a := c.service(http.MethodPost, "/v1/invitations", obj{"client_id": "secure", "email": invited.rawEmail, "display_name": invited.name, "roles": []string{"user"}}).
		want(http.StatusCreated, "")
	accounts = append(accounts, a.str("account_id"))
	accepted := c.post("/v1/invitations/accept", obj{"token": c.link(invited.email, "auth.invitation_link"), "password": invited.password,
		"identifiers": obj{"phone": invited.rawPhone}}).want(http.StatusOK, "")
	r = registration{flow: accepted.str("flow_id"), handle: accepted.str("handle")}
	c.verify(r, "phone", c.code(invited.phone, "auth.phone_verification_code")).want(http.StatusOK, "")
	_, enrolled := c.enrol(c.complete(r).want(http.StatusAccepted, "MFA_ENROLMENT_REQUIRED").str("handle"))
	c.do(call{method: http.MethodDelete, path: "/v1/sessions/current", token: enrolled.str("access_token")}).want(http.StatusNoContent, "")

	// Support: a status, the sessions, MFA, and the account closed.
	c.setStatus(p.id, "suspended").want(http.StatusOK, "")
	c.setStatus(p.id, "active").want(http.StatusOK, "")
	c.service(http.MethodPost, "/v1/accounts/"+p.id+"/sessions/revoke", obj{"reason_code": "admin_action"}).want(http.StatusNoContent, "")
	c.service(http.MethodPost, "/v1/accounts/"+p.id+"/mfa/reset", nil).want(http.StatusNoContent, "")
	c.service(http.MethodDelete, "/v1/accounts/"+p.id, nil).want(http.StatusNoContent, "")
	return accounts
}

// complete fails unless the places have all that was written about the accounts: each event and
// each delivery request that was sent, the latter as the contract has it.
func complete(c *client, accounts []string, places map[string][]string) {
	c.Helper()
	rows, err := s.db.QueryContext(c.Context(), `SELECT destination, CASE destination WHEN 'event' THEN id::text ELSE body->>'request_id' END
		FROM outbox WHERE subject = ANY($1) AND last_error IS NULL`, accounts)
	if err != nil {
		c.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	n := map[string]int{}
	for rows.Next() {
		var destination, id string
		if err := rows.Scan(&destination, &id); err != nil {
			c.Fatal(err)
		}
		n[destination]++
		place := map[string]string{"event": inEvents, "delivery": inRequests}[destination]
		i := slices.IndexFunc(places[place], func(text string) bool { return strings.Contains(text, `"`+id+`"`) })
		switch {
		case i < 0:
			c.Errorf("the %s have no %s", place, id)
		case place == inRequests:
			s.checkContract(func(v *apitest.Validator) { v.CheckSchema(c, "DeliveryRequest", []byte(places[place][i])) })
		}
	}
	if err := rows.Err(); err != nil {
		c.Fatal(err)
	}
	if n["event"] < 20 || n["delivery"] < 20 {
		c.Errorf("%v written about the accounts; want more", n)
	}
}

// plant puts a value of its own in each place, and returns them.
func plant(c *client) map[string]string {
	c.Helper()
	planted := map[string]string{}
	for _, place := range []string{inOutbox, inAudit, inEvents, inRequests, inLogs} {
		planted[place] = mark()
	}
	c.exec(`INSERT INTO outbox (id, destination, type, body, created_at, next_attempt_at, published_at)
		VALUES (gen_random_uuid(), 'delivery', 'e2e.planted', jsonb_build_object('x', $1::text), now(), now(), now())`, planted[inOutbox])
	c.exec(`INSERT INTO auth_audit (actor_kind, action, outcome, details)
		VALUES ('system', 'e2e.planted', 'success', jsonb_build_object('x', $1::text))`, planted[inAudit])
	if err := s.events.publish(c.Context(), amqp.Publishing{Body: mustJSON(c, obj{"x": planted[inEvents]})}); err != nil {
		c.Fatal(err)
	}
	// Refused when it is resolved, which is after it was received.
	send := func(url string, body obj, header http.Header) {
		req, err := http.NewRequestWithContext(c.Context(), http.MethodPost, url, bytes.NewReader(mustJSON(c, body)))
		if err != nil {
			c.Fatal(err)
		}
		req.Header = header
		resp, err := httpClient.Do(req)
		if err != nil {
			c.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	send(s.inbox+"/v1/requests", obj{"request_id": "e2e:" + random(8), "type": "e2e.planted", "recipient": planted[inRequests]}, http.Header{})
	// In auth1's own log, by the one value of a request that it keeps there.
	send(s.a.url()+"/v1/sessions", obj{}, http.Header{"X-Request-Id": {planted[inLogs]}})
	return planted
}

// search reads each place.
func search(c *client) map[string][]string {
	c.Helper()
	rows := func(table string) string {
		return one[string](c, "SELECT coalesce(string_agg(to_jsonb(r)::text, E'\\n'), '') FROM "+table+" r")
	}
	logs, err := s.logs(c.Context())
	if err != nil {
		c.Fatal(err)
	}
	var events []string
	for _, e := range s.events.all() {
		events = append(events, e.raw)
	}
	return map[string][]string{
		inOutbox: {rows("outbox")}, inAudit: {rows("auth_audit")}, inEvents: events, inRequests: c.requests(), inLogs: {logs},
	}
}

func mustJSON(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

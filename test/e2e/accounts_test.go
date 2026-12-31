//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"testing"
)

// The states of an account (SDD §8.1).
var states = []string{"pending", "active", "suspended", "banned", "deleted"}

// into gives a new person an account in the state, reached through the API: a pending one is a
// registration not completed, with both identifiers verified. The others have a verified email and
// phone and a session from before the state.
func (c *client) into(state string) *person {
	c.Helper()
	p := newPerson()
	if state == "pending" {
		r := c.start("native", p, true)
		c.verifyAll(r, p, true)
		c.ageSends(r.flow)
		p.id = c.accountOf(r.flow)
		return p
	}
	c.registerAs(p, true)
	c.move(p.id, state)
	return p
}

// move brings an active account into the state.
func (c *client) move(id, state string) {
	c.Helper()
	switch state {
	case "active":
	case "deleted":
		c.service(http.MethodDelete, "/v1/accounts/"+id, nil).want(http.StatusNoContent, "")
	default:
		c.setStatus(id, state).want(http.StatusOK, "")
	}
}

// restricted reports whether the state's tokens are for auth1 alone.
func restricted(state string) bool { return state == "suspended" || state == "banned" }

// wantTokens fails unless the answer's token is what an account in the state gets on native.
func (a answer) wantTokens(state string) {
	a.t.Helper()
	a.want(http.StatusOK, "")
	audience := "example-native"
	if restricted(state) {
		audience = issuer
	}
	if c := claims(a.t, a.str("access_token")); c["aud"] != audience || c["status"] != state || a.str("account_status") != state {
		a.t.Errorf("%s: aud %v, status %v and %s; want %s, %s", a.call, c["aud"], c["status"], a.str("account_status"), audience, state)
	}
}

// TestT7StatesAndFlows: what each flow does in each state, cell by cell of SDD §8.1. The cells the
// table leaves out ("—") have no session or no flow to try.
func TestT7StatesAndFlows(t *testing.T) {
	t.Parallel()
	hasSession := func(state string) bool { return state != "pending" }
	flows := map[string]struct {
		in  func(state string) bool // nil for every state
		try func(c *client, state string, p *person)
	}{
		"sign in": {try: func(c *client, state string, p *person) {
			a := c.signIn("native", p)
			switch state {
			case "pending":
				a.want(http.StatusForbidden, "REGISTRATION_INCOMPLETE")
				c.signInFrom("native", p.email, "not-"+p.password, "").want(http.StatusUnauthorized, "INVALID_CREDENTIALS")
				unverified := newPerson()
				c.start("native", unverified, false)
				c.signIn("native", unverified).want(http.StatusUnauthorized, "INVALID_CREDENTIALS")
			case "deleted":
				a.want(http.StatusUnauthorized, "INVALID_CREDENTIALS")
			default:
				a.wantTokens(state)
			}
		}},
		"ask for a sign-in code": {try: func(c *client, state string, p *person) {
			before := c.sent(p.id)
			handle := c.post("/v1/sessions/otp", obj{"client_id": "otp", "identifier": obj{"type": "phone", "value": p.phone}}).
				want(http.StatusAccepted, "").str("handle")
			sent := c.sent(p.id) - before // written before the answer
			if state == "pending" || state == "deleted" {
				if sent != 0 {
					c.Errorf("%d messages; want none", sent)
				}
				return
			}
			c.post("/v1/sessions/otp/verify", obj{"handle": handle, "code": c.code(p.phone, "auth.sign_in_code")}).want(http.StatusOK, "")
		}},
		"refresh": {in: hasSession, try: func(c *client, state string, p *person) {
			a := c.refresh(p.refresh)
			if state != "deleted" {
				a.wantTokens(state)
				return
			}
			a.want(http.StatusUnauthorized, "SESSION_INVALID")
			if n := one[int](c, "SELECT count(*) FROM sessions WHERE account_id = $1 AND revoked_at IS NULL", p.id); n != 0 {
				c.Errorf("%d sessions of a deleted account are live", n)
			}
		}},
		"password reset": {try: func(c *client, state string, p *person) {
			if state == "pending" || state == "deleted" {
				before := c.sent(p.id)
				c.post("/v1/password-resets", obj{"client_id": "web", "value": p.email}).want(http.StatusAccepted, "")
				if n := c.sent(p.id); n != before {
					c.Errorf("%d messages; want none", n-before)
				}
				return
			}
			token, started := c.reset(p.email)
			c.completeReset(started.str("flow_id"), token, newPassword, nil).want(http.StatusNoContent, "")
			p.password = newPassword
			c.signIn("native", p).wantTokens(state) // the status is as it was
		}},
		"a sensitive operation": {in: func(state string) bool { return hasSession(state) && state != "deleted" }, try: func(c *client, state string, p *person) {
			a := c.me(http.MethodPost, "/v1/me/password", p.token, proof(p.password, nil, obj{"new_password": newPassword}))
			if state == "active" {
				a.want(http.StatusNoContent, "")
			} else {
				a.want(http.StatusForbidden, "ACCOUNT_RESTRICTED")
			}
		}},
		"resume": {in: func(state string) bool { return state == "pending" }, try: func(c *client, _ string, p *person) {
			email := obj{"type": "email", "value": p.email}
			c.post("/v1/registrations/resume", obj{"client_id": "native", "identifier": email}).want(http.StatusAccepted, "")
			c.post("/v1/registrations/resume/verify", obj{"identifier": email, "code": c.code(p.email, "auth.registration_resume")}).want(http.StatusOK, "")
		}},
		"introspection": {in: hasSession, try: func(c *client, state string, p *person) {
			in := c.introspect(p.token)
			if state == "deleted" {
				if in.body["active"] != false || len(in.body) != 1 {
					c.Errorf("%s; want inactive", in.raw)
				}
			} else if in.body["active"] != true || in.body["status"] != state {
				c.Errorf("%s; want active, %s", in.raw, state)
			}
		}},
	}
	for name, flow := range flows {
		for _, state := range states {
			if flow.in != nil && !flow.in(state) {
				continue
			}
			t.Run(name+"/"+state, func(t *testing.T) {
				t.Parallel()
				c := newClient(t)
				flow.try(c, state, c.into(state))
			})
		}
	}
	for _, state := range states[1:] {
		t.Run("confirming an email change's link/"+state, func(t *testing.T) {
			t.Parallel()
			c := newClient(t)
			p := c.register(false)
			moved := newPerson().email
			c.me(http.MethodPost, "/v1/me/email-changes", p.token, proof(p.password, nil, obj{"new_email": moved})).want(http.StatusAccepted, "")
			c.confirmLink(c.link(p.email, "auth.email_change_confirm_old")).want(http.StatusOK, "")
			last := c.link(moved, "auth.email_change_confirm_new")
			c.move(p.id, state)
			if state != "active" {
				c.confirmLink(last).want(http.StatusGone, "CHALLENGE_CLOSED")
			}
			if state == "deleted" {
				return
			}
			if restricted(state) {
				c.signIn("native", p).wantTokens(state) // under the old address
				c.setStatus(p.id, "active").want(http.StatusOK, "")
			}
			if a := c.confirmLink(last).want(http.StatusOK, ""); a.body["complete"] != true {
				t.Errorf("%s; want the change complete", a.raw)
			}
			c.signInFrom("native", moved, p.password, "").want(http.StatusOK, "")
		})
	}
}

// record returns the account as the directory has it.
func (c *client) record(id string) obj {
	c.Helper()
	a := c.service(http.MethodPost, "/v1/directory/accounts/batch-get", obj{"ids": []string{id}, "include_deleted": true}).want(http.StatusOK, "")
	list := a.body["accounts"].([]any)
	if len(list) != 1 {
		c.Fatalf("%s; want account %s", a.raw, id)
	}
	return list[0].(obj)
}

// TestT25Transitions: every cell of the table of transitions through account control (SDD §8.1).
func TestT25Transitions(t *testing.T) {
	t.Parallel()
	const refused, allowed, none = "refused", "allowed", "no-op"
	const until = "2100-01-01T00:00:00Z"
	table := map[string][4]string{ // to active, suspended, banned, deleted
		"pending":   {refused, refused, refused, allowed},
		"active":    {none, allowed, allowed, allowed},
		"suspended": {allowed, allowed, allowed, allowed},
		"banned":    {allowed, allowed, allowed, allowed},
		"deleted":   {refused, refused, refused, none},
	}
	for from, row := range table {
		for i, to := range states[1:] {
			t.Run(from+" to "+to, func(t *testing.T) {
				t.Parallel()
				c := newClient(t)
				id := c.into(from).id
				before := c.record(id)
				reported := func() int {
					return one[int](c, `SELECT count(*) FROM outbox WHERE destination = 'event' AND subject = $1
						AND type IN ('account.status_changed', 'account.deleted')`, id)
				}
				events := reported()

				var a answer
				if to == "deleted" {
					a = c.service(http.MethodDelete, "/v1/accounts/"+id, nil)
				} else {
					body := obj{"status": to}
					if to != "active" {
						body["reason_code"] = "policy_violation" // into gives another
					}
					if to == "suspended" {
						body["until"] = until // into gives none
					}
					a = c.service(http.MethodPut, "/v1/accounts/"+id+"/status", body)
				}
				after := c.record(id)
				switch row[i] {
				case refused:
					a.want(http.StatusConflict, "STATUS_TRANSITION_INVALID")
					if x, y := fmt.Sprint(before), fmt.Sprint(after); x != y || reported() != events {
						t.Errorf("a refusal changed %s to %s", x, y)
					}
					return
				case none:
					events-- // none to come
				}
				if to == "deleted" {
					a.want(http.StatusNoContent, "")
				} else {
					a.want(http.StatusOK, "")
				}
				if after["status"] != to || restricted(to) && after["status_reason"] != "policy_violation" {
					t.Errorf("the account is %v; want %s", after, to)
				}
				if got, _ := after["status_until"].(string); (to == "suspended") != (got == until) {
					t.Errorf("until %q; want %s for a suspension alone", got, until)
				}
				if n := reported(); n != events+1 {
					t.Errorf("%d events of a change; want %d", n, events+1)
				}
			})
		}
	}
}

// TestT10CallerScope: a service without the operation's scope is refused, and an identity header
// from an address that is not a sidecar's says nothing.
func TestT10CallerScope(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(false)
	read := func(on *replica, identity string) answer {
		return c.at(on).do(call{method: http.MethodPost, path: "/v1/directory/accounts/batch-get", identity: identity,
			body: obj{"ids": []string{p.id}}})
	}
	read(s.a, reader).want(http.StatusOK, "")
	read(s.a, notifier).want(http.StatusForbidden, "CALLER_NOT_ALLOWED")
	c.do(call{method: http.MethodPut, path: "/v1/accounts/" + p.id + "/status", identity: reader, key: random(8),
		body: obj{"status": "banned", "reason_code": "admin_action"}}).want(http.StatusForbidden, "CALLER_NOT_ALLOWED")
	if st := c.record(p.id)["status"]; st != "active" {
		t.Errorf("the account is %v after a refused call", st)
	}
	// The same header, to a replica that takes nobody here for a sidecar.
	read(s.policy, reader).want(http.StatusUnauthorized, "TOKEN_INVALID")
	read(s.policy, support).want(http.StatusUnauthorized, "TOKEN_INVALID")
}

// TestT11Directory: a search finds an account by a verified identifier only, and records have values
// only for a caller that may read them.
func TestT11Directory(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := newPerson()
	r := c.start("native", p, true)
	c.verify(r, "email", c.code(p.email, "auth.email_verification_code")).want(http.StatusOK, "")
	account := c.accountOf(r.flow)
	search := func(identity, typ, value string) answer {
		return c.do(call{method: http.MethodPost, path: "/v1/directory/accounts/search", identity: identity,
			body: obj{"identifier": obj{"type": typ, "value": value}}}).want(http.StatusOK, "")
	}
	if a := search(support, "phone", p.phone); len(a.body["accounts"].([]any)) != 0 {
		t.Errorf("found by a phone not verified: %s", a.raw)
	}
	c.verify(r, "phone", c.code(p.phone, "auth.phone_verification_code")).want(http.StatusOK, "")
	for typ, value := range map[string]string{"phone": p.phone, "email": p.email} {
		a := search(support, typ, value)
		if !bytes.Contains(a.raw, []byte(account)) || !bytes.Contains(a.raw, []byte(p.email)) || !bytes.Contains(a.raw, []byte(p.phone)) {
			t.Errorf("by the verified %s: %s; want account %s with its values", typ, a.raw, account)
		}
	}

	for name, a := range map[string]answer{
		"search": search(reader, "email", p.email),
		"batch-get": c.do(call{method: http.MethodPost, path: "/v1/directory/accounts/batch-get", identity: reader,
			body: obj{"ids": []string{account}}}).want(http.StatusOK, ""),
		"list": c.do(call{method: http.MethodPost, path: "/v1/directory/accounts/list", identity: reader,
			body: obj{"statuses": []string{"pending"}, "limit": 100}}).want(http.StatusOK, ""),
	} {
		if name != "list" && !bytes.Contains(a.raw, []byte(account)) {
			t.Errorf("%s without the scope: %s; want account %s", name, a.raw, account)
		}
		if len(a.body["accounts"].([]any)) == 0 || bytes.Contains(a.raw, []byte(`"identifiers"`)) || bytes.Contains(a.raw, []byte("@")) {
			t.Errorf("%s without the scope: %s; want records without values", name, a.raw)
		}
	}
}

// deliveryRequest is one as the notification service received it.
type deliveryRequest struct {
	RequestID string `json:"request_id"`
	Type      string `json:"type"`
	Recipient string `json:"recipient"`
	Variables obj    `json:"variables"`
}

// requestTo returns the delivery request that the message came from.
func (c *client) requestTo(m message) deliveryRequest {
	c.Helper()
	for _, raw := range c.requests() {
		var r deliveryRequest
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			c.Fatal(err)
		}
		if r.RequestID == m.RequestID {
			return r
		}
	}
	c.Fatalf("no request %s", m.RequestID)
	return deliveryRequest{}
}

// resolve asks the hook for the request's recipient and code, as the notification service does.
func (c *client) resolve(r deliveryRequest) obj {
	c.Helper()
	return c.do(call{method: http.MethodPost, path: "/v1/hooks/delivery/resolve", identity: notifier, body: obj{
		"request_id": r.RequestID, "type": r.Type, "references": []any{r.Recipient, r.Variables["code"]}}}).
		want(http.StatusOK, "").body["values"].(obj)
}

// TestT12ClosedChallenge: the resolver gives the values of a message while its challenge is open, and
// nothing once it is used, expired or exhausted. The message is a phone change's, whose address is the
// challenge's too: an account's own identifier resolves for as long as it is current (TDD-06 §6).
func TestT12ClosedChallenge(t *testing.T) {
	t.Parallel()
	type change struct {
		flow   string
		verify func(code string) answer
	}
	for name, closeIt := range map[string]func(c *client, ch change, code string){
		"used": func(_ *client, ch change, code string) { ch.verify(code).want(http.StatusNoContent, "") },
		"expired": func(c *client, ch change, _ string) {
			c.exec("UPDATE challenges SET expires_at = now() - interval '1 second' WHERE flow_id = $1", ch.flow)
		},
		"exhausted": func(_ *client, ch change, code string) {
			for range 2 {
				ch.verify(wrongCode(code)).want(http.StatusBadRequest, "CODE_INVALID")
			}
			ch.verify(wrongCode(code)).want(http.StatusGone, "CHALLENGE_CLOSED")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newClient(t)
			p := c.register(false)
			phone := newPhone()
			started := c.me(http.MethodPost, "/v1/me/phone-changes", p.token, proof(p.password, nil, obj{"new_phone": phone})).
				want(http.StatusAccepted, "")
			ch := change{flow: started.str("flow_id"), verify: func(code string) answer {
				return c.me(http.MethodPost, "/v1/me/phone-changes/"+started.str("flow_id")+"/verify", p.token,
					obj{"handle": started.str("handle"), "code": code})
			}}
			m := c.message(phone, "auth.phone_change_code")
			request, code := c.requestTo(m), m.variable("code")
			if got := c.resolve(request); got[request.Recipient] != phone || got[request.Variables["code"].(string)] != code {
				t.Fatalf("an open challenge resolves to %v; want %s and its code", got, phone)
			}
			closeIt(c, ch, code)
			if got := c.resolve(request); len(got) != 0 {
				t.Errorf("a challenge that is %s resolves to %v; want nothing", name, got)
			}
		})
	}
}

// TestT23ResolverTwice: the resolver called twice for one request gives the same values and moves
// no counter.
func TestT23ResolverTwice(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := newPerson()
	r := c.start("native", p, false)
	m := c.message(p.email, "auth.email_verification_code")
	request := c.requestTo(m)
	account := c.accountOf(r.flow)
	// Every row of the person but the audit, which records each call. The relay marks the outbox
	// row published once the notification service, which has the message, has answered.
	eventually(t, sendLimit, "the message marked published", func() bool {
		return one[int](c, "SELECT count(*) FROM outbox WHERE subject = $1 AND published_at IS NULL", account) == 0
	})
	rows := func() string {
		return one[string](c, `SELECT concat_ws(E'\n',
			(SELECT to_jsonb(a) FROM accounts a WHERE id = $1),
			(SELECT jsonb_agg(to_jsonb(i) ORDER BY id) FROM identifiers i WHERE account_id = $1),
			(SELECT jsonb_agg(to_jsonb(f) ORDER BY id) FROM flows f WHERE account_id = $1),
			(SELECT jsonb_agg(to_jsonb(ch) ORDER BY ch.id) FROM challenges ch JOIN flows f ON f.id = flow_id WHERE account_id = $1),
			(SELECT jsonb_agg(to_jsonb(cs) ORDER BY send) FROM challenge_sends cs JOIN challenges ch ON ch.id = challenge_id
				JOIN flows f ON f.id = flow_id WHERE account_id = $1),
			(SELECT jsonb_agg(to_jsonb(o) ORDER BY id) FROM outbox o WHERE subject = $1))`, account)
	}
	before := rows()
	first, second := c.resolve(request), c.resolve(request)
	if fmt.Sprint(first) != fmt.Sprint(second) || first[request.Variables["code"].(string)] != m.variable("code") {
		t.Errorf("resolved to %v, then %v; want the address and code twice", first, second)
	}
	if after := rows(); after != before {
		t.Errorf("resolving changed\n%s\nto\n%s", before, after)
	}
	c.verify(r, "email", m.variable("code")).want(http.StatusOK, "") // no try was used up
}

// TestT26IdempotencyKey: the same request under its key again gets the same answer and is not
// applied again; another body under the key is refused.
func TestT26IdempotencyKey(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(false)
	q := call{method: http.MethodPut, path: "/v1/accounts/" + p.id + "/status", identity: support, key: random(8),
		body: obj{"status": "suspended", "reason_code": "admin_action"}}
	first := c.do(q).want(http.StatusOK, "")
	c.setStatus(p.id, "active").want(http.StatusOK, "") // applied again, the retry would suspend it
	state := c.record(p.id)

	if again := c.do(q); again.status != first.status || !bytes.Equal(again.raw, first.raw) {
		t.Errorf("the retry: %d %s; want the first answer, %s", again.status, again.raw, first.raw)
	}
	q.body = obj{"status": "banned", "reason_code": "admin_action"}
	c.do(q).want(http.StatusUnprocessableEntity, "IDEMPOTENCY_KEY_REUSED")
	if now := c.record(p.id); fmt.Sprint(now) != fmt.Sprint(state) {
		t.Errorf("the account went from %v to %v", state, now)
	}
	q.key = random(8)
	c.do(q).want(http.StatusOK, "") // the key alone held it back
}

// TestT27Closed: a closed account has no session and cannot sign in, and its identifiers register
// again as another account's.
func TestT27Closed(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(true)
	closed := p.id
	c.startWith("native", p, obj{"email": p.email, "phone": p.phone}).want(http.StatusConflict, "IDENTIFIER_TAKEN")
	c.service(http.MethodDelete, "/v1/accounts/"+closed, nil).want(http.StatusNoContent, "")

	// Before anything uses the session: a refresh would revoke it itself, for the account's status.
	if n := one[int](c, "SELECT count(*) FROM sessions WHERE account_id = $1 AND revoked_at IS NULL", closed); n != 0 {
		t.Errorf("%d sessions are live after the account was closed; want none", n)
	}
	c.refresh(p.refresh).want(http.StatusUnauthorized, "SESSION_INVALID")
	c.me(http.MethodGet, "/v1/me", p.token, nil).want(http.StatusUnauthorized, "TOKEN_INVALID")
	c.signIn("native", p).want(http.StatusUnauthorized, "INVALID_CREDENTIALS")
	c.event(closed, "account.deleted")

	c.registerAs(p, true)
	if p.id == closed {
		t.Error("the identifiers registered as the closed account")
	}
	c.signIn("native", p).want(http.StatusOK, "")
}

// TestT33MFAReset: a reset by support erases the factor and the codes, ends the sessions and tells
// the person; the next sign-in on a client that requires MFA enrols.
func TestT33MFAReset(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(false)
	app := c.enable(p)
	c.message(p.email, "auth.notice_mfa_changed") // of the enrolment
	c.step("native", p, "MFA_REQUIRED")

	c.service(http.MethodPost, "/v1/accounts/"+p.id+"/mfa/reset", nil).want(http.StatusNoContent, "")
	c.refresh(p.refresh).want(http.StatusUnauthorized, "SESSION_INVALID")
	if how := c.message(p.email, "auth.notice_mfa_changed").variable("change"); how != "reset" {
		t.Errorf("notice of %q; want reset", how)
	}
	left := one[int](c, `SELECT (SELECT count(*) FROM totp_factors WHERE account_id = $1)
		+ (SELECT count(*) FROM recovery_codes WHERE account_id = $1)`, p.id)
	if left != 0 {
		t.Errorf("%d factors and recovery codes are left", left)
	}
	c.event(p.id, "account.mfa_reset")

	fresh, done := c.enrol(c.step("secure", p, "MFA_ENROLMENT_REQUIRED"))
	if got := done.amr(); !slices.Contains(got, "mfa") {
		t.Errorf("amr %v after enrolling again; want mfa in it", got)
	}
	handle := c.step("secure", p, "MFA_REQUIRED")
	c.secondFactor(handle, recovery(app.recovery())).want(http.StatusBadRequest, "CODE_INVALID") // of the old factor
	c.secondFactor(handle, recovery(fresh.recovery())).want(http.StatusOK, "")
}

//go:build e2e

package e2e

import (
	"net/http"
	"slices"
	"testing"
	"time"
)

// TestT1SamePhone: two pending accounts hold one phone, and the second to verify it is refused.
func TestT1SamePhone(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	first, second := newPerson(), newPerson()
	second.phone = first.phone
	r1 := c.start("native", first, true)
	code1 := c.code(first.phone, "auth.phone_verification_code")
	c.ageSends(r1.flow)
	r2 := c.start("native", second, true)
	code2 := c.code(second.phone, "auth.phone_verification_code")

	c.verify(r1, "phone", code1).want(http.StatusOK, "")
	c.verify(r2, "phone", code2).want(http.StatusConflict, "IDENTIFIER_TAKEN")
}

// TestT2CallingCode: a phone outside the calling-code list is refused; one inside is not.
func TestT2CallingCode(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := newPerson()
	for _, phone := range []string{"+12025550123", "+33612345678"} {
		c.startWith("native", p, obj{"email": p.email, "phone": phone}).want(http.StatusUnprocessableEntity, "IDENTIFIER_NOT_ALLOWED")
	}
	c.start("native", p, true)
}

// TestT3PhoneInPassword: a password that contains the account's phone in national form is refused,
// for that reason alone; with somebody else's phone in it, it is accepted.
func TestT3PhoneInPassword(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p, other := newPerson(), newPerson()
	p.password = "my-number-0" + p.phone[len("+44"):] + "!"
	a := c.startWith("native", p, obj{"email": p.email, "phone": p.phone}).want(http.StatusUnprocessableEntity, "PASSWORD_REJECTED")
	if reasons := a.strs("reasons"); !slices.Equal(reasons, []string{"contains_identifier"}) {
		t.Errorf("reasons %v; want contains_identifier alone", reasons)
	}
	other.password = p.password
	c.start("native", other, true)
}

// TestT18Expiry: an abandoned registration holds its verified phone until it expires; then the job
// retires its identifiers and the same values register again.
func TestT18Expiry(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := newPerson()
	r := c.start("native", p, true)
	c.verify(r, "phone", c.code(p.phone, "auth.phone_verification_code")).want(http.StatusOK, "")
	c.code(p.email, "auth.email_verification_code") // never used: the email stays unverified
	account := c.accountOf(r.flow)
	again := func() answer { return c.startWith("native", p, obj{"email": p.email, "phone": p.phone}) }
	again().want(http.StatusConflict, "IDENTIFIER_TAKEN")

	c.exec("UPDATE flows SET expires_at = now() - interval '1 second' WHERE id = $1", r.flow)
	const current = "SELECT count(*) FROM identifiers WHERE account_id = $1 AND retired_at IS NULL"
	// The job runs every minute.
	eventually(t, 90*time.Second, "the identifiers retired by the expiry job", func() bool { return one[int](c, current, account) == 0 })
	if status := one[string](c, "SELECT status FROM accounts WHERE id = $1", account); status != "deleted" {
		t.Errorf("the expired account is %s; want deleted", status)
	}
	c.event(account, "account.registration_expired")
	c.ageSends(r.flow)
	fresh := again().want(http.StatusCreated, "")
	c.verifyAll(registration{flow: fresh.str("flow_id"), handle: fresh.str("handle")}, p, true)
}

// TestT19Resume: resume sends a message to the address for each open flow that holds it; the code
// verifies the identifier and replaces the handle, and the old handle is refused.
func TestT19Resume(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	first, second := newPerson(), newPerson()
	second.phone = first.phone
	r1 := c.start("native", first, true)
	c.ageSends(r1.flow)
	r2 := c.start("native", second, true)
	c.ageSends(r2.flow)

	phone := obj{"type": "phone", "value": first.phone}
	c.post("/v1/registrations/resume", obj{"client_id": "native", "identifier": phone}).want(http.StatusAccepted, "")
	codes := map[string]string{}
	for range 2 {
		m := c.message(first.phone, "auth.registration_resume")
		flow := one[string](c, "SELECT flow_id FROM challenges WHERE id = $1", m.RequestID[:36])
		codes[flow], _ = m.Variables["code"].(string)
	}
	if codes[r1.flow] == "" || codes[r2.flow] == "" {
		t.Fatalf("codes for the flows %v; want one for each of %s and %s", codes, r1.flow, r2.flow)
	}

	a := c.post("/v1/registrations/resume/verify", obj{"identifier": phone, "code": codes[r1.flow]}).want(http.StatusOK, "")
	resumed := registration{flow: a.str("flow_id"), handle: a.str("handle")}
	if resumed.flow != r1.flow || resumed.handle == r1.handle || !slices.Equal(a.strs("pending_types"), []string{"email"}) {
		t.Fatalf("resumed %s; want flow %s under a new handle with the email left", a.raw, r1.flow)
	}
	code := c.code(first.email, "auth.email_verification_code")
	c.verify(r1, "email", code).want(http.StatusGone, "CHALLENGE_CLOSED")
	c.verify(resumed, "email", code).want(http.StatusOK, "")
	c.complete(r1).want(http.StatusGone, "CHALLENGE_CLOSED")
	c.complete(resumed).want(http.StatusOK, "")
	// A flow that no code resumed keeps its handle.
	c.verify(r2, "email", c.code(second.email, "auth.email_verification_code")).want(http.StatusOK, "")
}

// TestT20SharedSendBudget: ten pending accounts with one email share its five messages an hour.
func TestT20SharedSendBudget(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := newPerson()
	const accounts, budget = 10, 5 // otp.max_sends_per_hour
	var last registration
	for range accounts {
		last = c.start("native", p, false)
		c.ageSends(last.flow) // the budget, not the minute between two messages
	}
	written := one[int](c, `SELECT count(*) FROM challenge_sends WHERE target_bidx =
		(SELECT target_bidx FROM challenges WHERE flow_id = $1 LIMIT 1)`, last.flow)
	if written != budget {
		t.Errorf("%d messages for %d accounts with one email; want %d", written, accounts, budget)
	}
	eventually(t, sendLimit, "the five messages", func() bool { return len(c.messages(p.email)) >= budget })
	resend := func(r registration) answer {
		return c.post("/v1/registrations/"+r.flow+"/resend", obj{"handle": r.handle, "identifier_type": "email"})
	}
	resend(last).want(http.StatusTooManyRequests, "RATE_LIMITED").retryAfter(time.Hour)
	if n := len(c.messages(p.email)); n != budget {
		t.Errorf("%d messages arrived; want %d", n, budget)
	}

	other := newPerson()
	r := c.start("native", other, false)
	c.ageSends(r.flow)
	resend(r).want(http.StatusAccepted, "")
}

// TestT21Invitation: under a policy that requires a phone an invited account stays pending until the
// phone is verified; then the client that requires MFA enrols it, and the other signs it in.
func TestT21Invitation(t *testing.T) {
	t.Parallel()
	for _, client := range []string{"native", "secure"} {
		t.Run(client, func(t *testing.T) {
			t.Parallel()
			c := newClient(t)
			p := newPerson()
			account, token := c.invite(client, p)
			status := func() string { return one[string](c, "SELECT status FROM accounts WHERE id = $1", account) }

			strict := c.at(s.policy)
			accept := obj{"token": token, "password": p.password}
			strict.post("/v1/invitations/accept", accept).want(http.StatusUnprocessableEntity, "VALIDATION_FAILED")
			accept["identifiers"] = obj{"phone": p.phone}
			a := strict.post("/v1/invitations/accept", accept).want(http.StatusOK, "")
			if types := a.strs("pending_types"); !slices.Equal(types, []string{"phone"}) {
				t.Fatalf("pending %v; want the phone", types)
			}
			r := registration{flow: a.str("flow_id"), handle: a.str("handle")}
			strict.complete(r).want(http.StatusConflict, "VERIFICATION_INCOMPLETE")
			if st := status(); st != "pending" {
				t.Fatalf("%s before the phone is verified; want pending", st)
			}
			strict.verify(r, "phone", c.code(p.phone, "auth.phone_verification_code")).want(http.StatusOK, "")

			done := strict.complete(r)
			if client == "native" {
				p.signedIn(done.want(http.StatusOK, ""))
			} else {
				done.want(http.StatusAccepted, "MFA_ENROLMENT_REQUIRED")
				if n := one[int](c, "SELECT count(*) FROM sessions WHERE account_id = $1", account); n != 0 {
					t.Errorf("%d sessions before enrolment; want none", n)
				}
				_, enrolled := strict.enrol(done.str("handle"))
				p.signedIn(enrolled)
			}
			if p.id != account || status() != "active" {
				t.Errorf("signed in to %s, which is %s; want %s, active", p.id, status(), account)
			}
		})
	}
	// The policy alone makes the difference: without it the same invitation needs no phone.
	c := newClient(t)
	p := newPerson()
	_, token := c.invite("native", p)
	a := c.post("/v1/invitations/accept", obj{"token": token, "password": p.password}).want(http.StatusOK, "")
	c.complete(registration{flow: a.str("flow_id"), handle: a.str("handle")}).want(http.StatusOK, "")
}

// invite invites the person to the client, and returns the account and the link's token.
func (c *client) invite(client string, p *person) (account, token string) {
	c.Helper()
	a := c.service(http.MethodPost, "/v1/invitations", obj{"client_id": client, "email": p.email, "display_name": "Person", "roles": []string{"user"}}).
		want(http.StatusCreated, "")
	return a.str("account_id"), c.link(p.email, "auth.invitation_link")
}

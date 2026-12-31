//go:build e2e

package e2e

import (
	"net/http"
	"testing"
)

const newPassword = "another-long-passphrase-41"

// variable returns the message's variable as a string.
func (m message) variable(name string) string { v, _ := m.Variables[name].(string); return v }

// TestT5ResetWithTOTP: the emailed link alone does not reset the password of an account with TOTP;
// with the second factor it does, and the account stays suspended with the same factor.
func TestT5ResetWithTOTP(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(false)
	app := c.enable(p)
	c.setStatus(p.id, "suspended").want(http.StatusOK, "")

	token, started := c.reset(p.email)
	if started.str("proof") != "totp" {
		t.Fatalf("proof %s; want totp", started.raw)
	}
	flow := started.str("flow_id")
	c.completeReset(flow, token, newPassword, nil).want(http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	c.completeReset(flow, token, newPassword, obj{"second_factor": totp(app.wrong())}).want(http.StatusBadRequest, "CODE_INVALID")
	// Neither changed anything: the old password still leads to the second step.
	c.step("native", p, "MFA_REQUIRED")
	c.completeReset(flow, token, newPassword, obj{"second_factor": recovery(app.recovery())}).want(http.StatusNoContent, "")

	c.signIn("native", p).want(http.StatusUnauthorized, "INVALID_CREDENTIALS")
	p.password = newPassword
	in := c.secondFactor(c.step("native", p, "MFA_REQUIRED"), totp(app.totp())).want(http.StatusOK, "")
	if in.str("account_status") != "suspended" {
		t.Errorf("signed in as %s; want suspended still", in.str("account_status"))
	}
	c.refresh(p.refresh).want(http.StatusUnauthorized, "SESSION_INVALID")
}

// TestT6EmailChange: where the old address must confirm, a change applies only after both links;
// where it is only told, after the new one's. Either way it gets a notice.
func TestT6EmailChange(t *testing.T) {
	t.Parallel()
	for policy, on := range map[string]*replica{"required": s.a, "notify": s.policy} {
		t.Run(policy, func(t *testing.T) {
			t.Parallel()
			c := newClient(t).at(on)
			p := newPerson()
			c.at(s.a).registerAs(p, false)
			old, moved := p.email, newPerson().email
			c.me(http.MethodPost, "/v1/me/email-changes", p.token, proof(p.password, nil, obj{"new_email": moved})).want(http.StatusAccepted, "")

			first := c.confirmLink(c.link(moved, "auth.email_change_confirm_new")).want(http.StatusOK, "")
			if first.body["complete"] != (policy == "notify") {
				t.Errorf("after the new address's link: %s", first.raw)
			}
			if policy == "required" {
				c.signInFrom("native", moved, p.password, "").want(http.StatusUnauthorized, "INVALID_CREDENTIALS")
				c.signIn("native", p).want(http.StatusOK, "")
				if second := c.confirmLink(c.link(old, "auth.email_change_confirm_old")).want(http.StatusOK, ""); second.body["complete"] != true {
					t.Errorf("after both links: %s", second.raw)
				}
			}
			c.message(old, "auth.notice_identifier_changed")
			c.signInFrom("native", moved, p.password, "").want(http.StatusOK, "")
			c.signIn("native", p).want(http.StatusUnauthorized, "INVALID_CREDENTIALS")
			for _, m := range c.messages(old) {
				if policy == "notify" && m.Type == "auth.email_change_confirm_old" {
					t.Error("the old address was asked to confirm")
				}
			}
			c.event(p.id, "account.identifier_changed")
		})
	}
}

// TestT32SensitiveOperations: each sensitive operation of an account with TOTP needs the second
// factor besides the password; for an account without it the password is enough.
func TestT32SensitiveOperations(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(true)
	app := c.enable(p)
	operations := []struct {
		name, method, path string
		more               obj
		plain              int // the answer without TOTP
	}{
		{"email change", http.MethodPost, "/v1/me/email-changes", obj{"new_email": newPerson().email}, http.StatusAccepted},
		{"phone change", http.MethodPost, "/v1/me/phone-changes", obj{"new_phone": newPhone()}, http.StatusAccepted},
		{"recovery codes", http.MethodPost, "/v1/me/recovery-codes", nil, http.StatusConflict},
		{"TOTP replacement", http.MethodPost, "/v1/me/totp/replacement", nil, http.StatusConflict},
		{"TOTP removal", http.MethodDelete, "/v1/me/totp", nil, http.StatusNoContent},
		{"password change", http.MethodPost, "/v1/me/password", obj{"new_password": newPassword}, http.StatusNoContent},
	}
	for _, op := range operations {
		a := c.me(op.method, op.path, p.token, proof(p.password, nil, op.more))
		if a.status != http.StatusForbidden || a.body["code"] != "REAUTHENTICATION_REQUIRED" {
			t.Errorf("%s without the factor: %d %s; want REAUTHENTICATION_REQUIRED", op.name, a.status, a.raw)
		}
	}
	if n := one[int](c, "SELECT factor_failures FROM accounts WHERE id = $1", p.id); n != len(operations) {
		t.Errorf("%d factor failures; want one for each of the %d operations", n, len(operations))
	}
	// The same call with the factor passes.
	last := operations[len(operations)-1]
	c.me(last.method, last.path, p.token, proof(p.password, recovery(app.recovery()), last.more)).want(last.plain, "")

	plain := c.register(true)
	operations[0].more, operations[1].more = obj{"new_email": newPerson().email}, obj{"new_phone": newPhone()}
	for _, op := range operations {
		a := c.me(op.method, op.path, plain.token, proof(plain.password, nil, op.more))
		if code := a.body["code"]; a.status != op.plain || code != nil && code != "MFA_STATE_INVALID" {
			t.Errorf("%s with the password alone: %d %s; want %d", op.name, a.status, a.raw, op.plain)
		}
	}
}

// TestT37SelfServiceMFA: a signed-in person turns TOTP on, gets the recovery codes once, and turns it
// off with reauthentication, which erases the codes, tells the person and the other services.
func TestT37SelfServiceMFA(t *testing.T) {
	t.Parallel()
	c := newClient(t)
	p := c.register(false)
	enrolled := func() (bool, float64) {
		me := c.me(http.MethodGet, "/v1/me", p.token, nil).want(http.StatusOK, "")
		return me.body["mfa_enrolled"].(bool), me.body["recovery_codes_remaining"].(float64)
	}
	app := newAuthenticator(t, c.me(http.MethodPost, "/v1/me/totp", p.token, proof(p.password, nil, nil)).want(http.StatusOK, "").str("secret"))
	if on, _ := enrolled(); on {
		t.Error("TOTP is on before a first code")
	}
	confirm := obj{"code": app.totp()}
	app.codes = c.me(http.MethodPost, "/v1/me/totp/confirm", p.token, confirm).want(http.StatusOK, "").strs("recovery_codes")
	if on, left := enrolled(); !on || left != 10 || len(app.codes) != 10 {
		t.Errorf("enrolled %t with %v codes left and %d given; want true, 10, 10", on, left, len(app.codes))
	}
	if again := c.me(http.MethodPost, "/v1/me/totp/confirm", p.token, confirm); again.body["recovery_codes"] != nil {
		t.Error("the recovery codes were given twice")
	}
	if how := c.message(p.email, "auth.notice_mfa_changed").variable("change"); how != "enrolled" {
		t.Errorf("notice of %q; want enrolled", how)
	}
	elsewhere := c.secondFactor(c.step("native", p, "MFA_REQUIRED"), recovery(app.recovery())).want(http.StatusOK, "").str("refresh_token")

	c.me(http.MethodDelete, "/v1/me/totp", p.token, proof(p.password, nil, nil)).want(http.StatusForbidden, "REAUTHENTICATION_REQUIRED")
	c.me(http.MethodDelete, "/v1/me/totp", p.token, proof(p.password, recovery(app.recovery()), nil)).want(http.StatusNoContent, "")
	if on, left := enrolled(); on || left != 0 {
		t.Errorf("enrolled %t with %v codes left after the removal; want false, 0", on, left)
	}
	if how := c.message(p.email, "auth.notice_mfa_changed").variable("change"); how != "removed" {
		t.Errorf("notice of %q; want removed", how)
	}
	c.event(p.id, "account.mfa_removed")
	c.refresh(elsewhere).want(http.StatusUnauthorized, "SESSION_INVALID") // only the session that removed it is left
	c.refresh(p.refresh).want(http.StatusOK, "")
	c.signIn("native", p).want(http.StatusOK, "")
}

// TestT38ResetStepUp: with the step-up on, resetting an account without TOTP takes the code sent to
// its verified phone; without a phone, or with the step-up off, the link is enough.
func TestT38ResetStepUp(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		on    *replica
		phone bool
		proof string
	}{
		"on, with a phone":    {s.policy, true, "sms"},
		"on, without a phone": {s.policy, false, "none"},
		"off, with a phone":   {s.a, true, "none"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newClient(t).register(tt.phone) // where no phone is required
			c := newClient(t).at(tt.on)
			token, started := c.reset(p.email)
			if got := started.str("proof"); got != tt.proof {
				t.Fatalf("proof %s; want %s", got, tt.proof)
			}
			flow := started.str("flow_id")
			var more obj
			if tt.proof == "sms" {
				code := c.code(p.phone, "auth.password_reset_code")
				c.completeReset(flow, token, newPassword, nil).want(http.StatusUnprocessableEntity, "VALIDATION_FAILED")
				c.completeReset(flow, token, newPassword, obj{"code": wrongCode(code)}).want(http.StatusBadRequest, "CODE_INVALID")
				c.signIn("native", p).want(http.StatusOK, "")
				more = obj{"code": code}
			}
			c.completeReset(flow, token, newPassword, more).want(http.StatusNoContent, "")
			p.password = newPassword
			c.signIn("native", p).want(http.StatusOK, "")
		})
	}
}

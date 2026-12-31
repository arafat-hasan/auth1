package app_test

import (
	"testing"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// These are auth1_sign_ins_total (TDD-08 §5.2): each step of a sign-in answered counts once, on its
// client, after its transaction.

// tryPassword signs the email in on web with the password pw.
func (e *enrolEnv) tryPassword(t *testing.T, email, pw string) error {
	t.Helper()
	_, err := e.signIn.Password(t.Context(), app.SignInPassword{ClientID: "web", Type: "email", Value: email,
		Password: flow.Secret(pw), IP: mfaIP})
	return err
}

func TestPasswordSignInsCounted(t *testing.T) {
	t.Parallel()
	e := newEnrolEnv(t)
	step := func(what, email, pw string, want counts) {
		t.Helper()
		_ = e.tryPassword(t, email, pw)
		wantCounted(t, e.metrics, what, "sign_in", want)
	}
	step("signed in", enrolEmail, mfaPassword, counts{"web first_factor ok": 1})
	step("second factor next", mfaEmail, mfaPassword, counts{"web first_factor mfa_required": 1})
	step("wrong password", enrolEmail, "nope", counts{"web first_factor invalid": 1})
	step("unknown email", "nobody@example.org", mfaPassword, counts{"web first_factor invalid": 1})
	step("a value that is no email", "nobody", mfaPassword, counts{"web first_factor invalid": 1})
	e.enrolStep(t)
	wantCounted(t, e.metrics, "enrolment next", "sign_in", counts{"secure first_factor enrolment_required": 1})

	e.exec(t, "UPDATE accounts SET status = 'suspended', status_reason = 'admin_action' WHERE id = ?", e.plainID)
	step("a restricted session", enrolEmail, mfaPassword, counts{"web first_factor restricted": 1})
	e.exec(t, "UPDATE accounts SET status = 'pending', status_reason = NULL WHERE id = ?", e.plainID)
	step("a pending account", enrolEmail, mfaPassword, counts{"web first_factor pending": 1})
	e.exec(t, "UPDATE accounts SET status = 'active' WHERE id = ?", e.plainID)
	e.exec(t, "UPDATE account_roles SET role = 'other' WHERE account_id = ?", e.plainID)
	step("no role of the client", enrolEmail, mfaPassword, counts{"web first_factor role": 1})
	e.exec(t, "UPDATE account_roles SET role = 'member' WHERE account_id = ?", e.plainID)

	for range 20 {
		_ = e.tryPassword(t, enrolEmail, "nope")
	}
	e.metrics.Take()
	step("a delayed bucket", enrolEmail, mfaPassword, counts{"web first_factor delayed": 1})

	for what, cmd := range map[string]app.SignInPassword{
		"unknown client": {ClientID: "nobody", Type: "email", Value: enrolEmail, IP: mfaIP},
		"unknown type":   {ClientID: "web", Type: "name", Value: enrolEmail, IP: mfaIP},
		"foreign origin": {ClientID: "web", Type: "email", Value: enrolEmail, Origin: "https://evil.example", IP: mfaIP},
	} {
		if _, err := e.signIn.Password(t.Context(), cmd); err == nil {
			t.Fatalf("%s signed in", what)
		}
		wantCounted(t, e.metrics, what, "sign_in", nil)
	}
	e.exec(t, "ALTER TABLE auth_audit ADD CONSTRAINT broken CHECK (action <> 'sign_in') NOT VALID")
	e.exec(t, "DELETE FROM sign_in_throttles")
	if err := e.tryPassword(t, enrolEmail, mfaPassword); err == nil {
		t.Fatal("signed in without its audit")
	}
	wantCounted(t, e.metrics, "a sign-in rolled back", "sign_in", nil)
}

func TestSecondStepsCounted(t *testing.T) {
	t.Parallel()
	e := newEnrolEnv(t)
	st := e.password(t, "web", "")
	e.metrics.Take()
	if _, err := e.second(t, st.Handle, totpValue(e.wrongTOTP())); err == nil {
		t.Fatal("a wrong code signed in")
	}
	wantCounted(t, e.metrics, "wrong code", "sign_in", counts{"web second_factor invalid": 1})
	if _, err := e.second(t, st.Handle, totpValue(e.totpNow())); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "right code", "sign_in", counts{"web second_factor ok": 1})
	if _, err := e.second(t, flow.Secret("nobody's"), totpValue(e.totpNow())); err == nil {
		t.Fatal("an unknown handle signed in")
	}
	wantCounted(t, e.metrics, "an unknown handle", "sign_in", nil)
	st = e.password(t, "web", "")
	e.metrics.Take()
	e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", e.accountID)
	if _, err := e.second(t, st.Handle, totpValue(e.totpNow())); err == nil {
		t.Fatal("signed in at L-11")
	}
	wantCounted(t, e.metrics, "at the failure limit", "sign_in", counts{"web second_factor delayed": 1})

	en := e.started(t)
	e.metrics.Take()
	if _, err := e.confirm(t, en.step.Handle, e.wrongCode(en.raw)); err == nil {
		t.Fatal("a wrong code confirmed")
	}
	wantCounted(t, e.metrics, "wrong enrolment code", "sign_in", counts{"secure enrolment invalid": 1})
	if _, err := e.confirm(t, en.step.Handle, e.code(en.raw, 0)); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "enrolled", "sign_in", counts{"secure enrolment ok": 1})
}

func TestOTPSignInsCounted(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	c := e.sent(t, ask("sms-optional", plainPhone))
	wantCounted(t, e.metrics, "a request", "sign_in", nil)
	for _, s := range []struct {
		what         string
		handle, code flow.Secret
		want         counts
	}{
		{"wrong code", c.Handle, notCode(c.code), counts{"sms-optional first_factor invalid": 1}},
		{"unknown handle", flow.Secret("nobody's"), c.code, nil},
		{"right code", c.Handle, c.code, counts{"sms-optional first_factor ok": 1}},
	} {
		_, _ = e.verify(t, s.handle, s.code)
		wantCounted(t, e.metrics, s.what, "sign_in", s.want)
	}
}

// TestRegistrationSignInCounted: completing a registration signs in.
func TestRegistrationSignInCounted(t *testing.T) {
	t.Parallel()
	e := newCompleteEnv(t)
	for client, result := range map[string]string{"web": "ok", "secure": "enrolment_required"} {
		r := e.verified(t, client, client+"@example.org")
		e.metrics.Take()
		if _, err := e.complete(t, r); err != nil {
			t.Fatal(err)
		}
		wantCounted(t, e.metrics, client, "sign_in", counts{client + " first_factor " + result: 1})
	}
}

// TestRegistrationSignInRefusedCounted: what refuses the sign-in of a completion counts as a password
// first factor; what refuses the completion itself does not.
func TestRegistrationSignInRefusedCounted(t *testing.T) {
	t.Parallel()
	e := newCompleteEnv(t)
	web := e.regOpts.Clients["web"]
	web.DefaultRoles = []string{"other"} // no role of the client's
	e.regOpts.Clients["web"] = web
	var err error
	if e.reg, err = app.NewRegistration(e.regDeps, e.regOpts); err != nil {
		t.Fatal(err)
	}
	r := e.verified(t, "web", "ada.one@example.org")
	e.metrics.Take()
	if _, err := e.complete(t, r); codeOf(err) != domain.CodeRoleNotPermitted {
		t.Fatalf("a completion without a role of the client: %v", err)
	}
	wantCounted(t, e.metrics, "no role of the client", "sign_in", counts{"web first_factor role": 1})
	unverified := e.start(t, "web", "ada.two@example.org")
	if _, err := e.complete(t, unverified); codeOf(err) != domain.CodeVerificationIncomplete {
		t.Fatalf("an unverified completion: %v", err)
	}
	wantCounted(t, e.metrics, "unverified", "sign_in", nil)
	e.exec(t, "UPDATE accounts SET status = 'active' WHERE id = ?", r.accountID)
	if _, err := e.complete(t, r); codeOf(err) != domain.CodeChallengeClosed {
		t.Fatalf("a completion of an active account: %v", err)
	}
	wantCounted(t, e.metrics, "closed", "sign_in", nil)
}

// refusals are the changes to id after which a sign-in is refused, with what each counts; undo takes
// them back.
func (e *otpEnv) refusals(t *testing.T, id uuid.UUID, try func(what, result string)) {
	t.Helper()
	e.opts.RestrictedSignIn = false
	e.rebuild(t)
	e.exec(t, "UPDATE accounts SET status = 'suspended', status_reason = 'admin_action' WHERE id = ?", id)
	try("suspended", "restricted")
	e.exec(t, "UPDATE accounts SET status = 'active', status_reason = NULL WHERE id = ?", id)
	e.exec(t, "UPDATE account_roles SET role = 'other' WHERE account_id = ?", id)
	try("no role of the client", "role")
	e.exec(t, "UPDATE account_roles SET role = 'member' WHERE account_id = ?", id)
}

func TestSignInRefusalsCounted(t *testing.T) {
	t.Parallel()
	t.Run("password", func(t *testing.T) {
		t.Parallel()
		e := newOTPEnv(t)
		e.refusals(t, e.plainID, func(what, result string) {
			e.metrics.Take()
			if err := e.tryPassword(t, enrolEmail, mfaPassword); err == nil {
				t.Fatalf("%s: signed in", what)
			}
			wantCounted(t, e.metrics, what, "sign_in", counts{"web first_factor " + result: 1})
		})
		e.exhaust(t, app.RuleSignInIP)
		if err := e.tryPassword(t, enrolEmail, mfaPassword); codeOf(err) != domain.CodeRateLimited {
			t.Fatalf("past L-2: %v", err)
		}
		wantCounted(t, e.metrics, "past L-2", "sign_in", nil)
	})
	t.Run("second factor", func(t *testing.T) {
		t.Parallel()
		e := newOTPEnv(t)
		st := e.password(t, "web", "")
		e.refusals(t, e.accountID, func(what, result string) {
			e.metrics.Take()
			if _, err := e.second(t, st.Handle, totpValue(e.totpNow())); err == nil {
				t.Fatalf("%s: signed in", what)
			}
			wantCounted(t, e.metrics, what, "sign_in", counts{"web second_factor " + result: 1})
		})
		for i := range 5 { // the last closes the flow
			_, err := e.second(t, st.Handle, totpValue(e.wrongTOTP()))
			if want := domain.CodeChallengeClosed; i == 4 && codeOf(err) != want {
				t.Fatalf("the last try: %v; want %s", err, want)
			}
			wantCounted(t, e.metrics, "a wrong code", "sign_in", counts{"web second_factor invalid": 1})
		}
		st = e.password(t, "web", "")
		e.metrics.Take()
		e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", e.accountID)
		if _, err := e.second(t, st.Handle, totpValue(e.wrongTOTP())); codeOf(err) != domain.CodeRateLimited {
			t.Fatalf("at L-11: %v", err)
		}
		wantCounted(t, e.metrics, "at L-11", "sign_in", counts{"web second_factor delayed": 1})
		e.exec(t, "UPDATE accounts SET factor_failures = 0, factor_failures_since = NULL WHERE id = ?", e.accountID)
		e.exhaust(t, app.RuleVerifyIP)
		if _, err := e.second(t, st.Handle, totpValue(e.totpNow())); codeOf(err) != domain.CodeRateLimited {
			t.Fatalf("past L-12: %v", err)
		}
		wantCounted(t, e.metrics, "past L-12", "sign_in", nil)
	})
	t.Run("enrolment", func(t *testing.T) {
		t.Parallel()
		e := newOTPEnv(t)
		en := e.started(t)
		e.refusals(t, e.plainID, func(what, result string) {
			e.metrics.Take()
			if _, err := e.confirm(t, en.step.Handle, e.code(en.raw, 0)); err == nil {
				t.Fatalf("%s: signed in", what)
			}
			wantCounted(t, e.metrics, what, "sign_in", counts{"secure enrolment " + result: 1})
		})
		e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", e.plainID)
		if _, err := e.confirm(t, en.step.Handle, e.code(en.raw, 0)); codeOf(err) != domain.CodeRateLimited {
			t.Fatalf("at L-11: %v", err)
		}
		wantCounted(t, e.metrics, "at L-11", "sign_in", counts{"secure enrolment delayed": 1})
	})
	t.Run("code", func(t *testing.T) {
		t.Parallel()
		e := newOTPEnv(t)
		c := e.sent(t, ask("sms-optional", plainPhone))
		e.refusals(t, e.plainID, func(what, result string) {
			e.metrics.Take()
			if _, err := e.verify(t, c.Handle, c.code); err == nil {
				t.Fatalf("%s: signed in", what)
			}
			wantCounted(t, e.metrics, what, "sign_in", counts{"sms-optional first_factor " + result: 1})
		})
		_, err := e.signIn.VerifyOTP(t.Context(), app.VerifySignInOTP{Handle: c.Handle, Code: c.code, Origin: "https://evil.example", IP: mfaIP})
		wantCodeInvalid(t, "a foreign origin", err)
		wantCounted(t, e.metrics, "a foreign origin", "sign_in", nil)
		e.expireCode(t)
		_, err = e.verify(t, c.Handle, c.code)
		wantCodeInvalid(t, "an expired code", err)
		wantCounted(t, e.metrics, "an expired code", "sign_in", counts{"sms-optional first_factor invalid": 1})
	})
	t.Run("code, next step", func(t *testing.T) {
		t.Parallel()
		e := newOTPEnv(t)
		for _, c := range []struct{ client, phone, result string }{
			{"sms-optional", mfaPhone, "mfa_required"}, {"sms-required", plainPhone, "enrolment_required"},
		} {
			sent := e.sent(t, ask(c.client, c.phone))
			e.metrics.Take()
			e.passes(t, sent)
			wantCounted(t, e.metrics, c.result, "sign_in", counts{c.client + " first_factor " + c.result: 1})
		}
	})
}

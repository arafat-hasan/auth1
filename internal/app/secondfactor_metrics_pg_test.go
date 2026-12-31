package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
)

// These are auth1_second_factor_total (TDD-08 §5.2): each TOTP or recovery code checked, at
// sign-in, reauthentication and reset.

func TestSecondFactorCountedAtSignIn(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	step := e.password(t, "web", "")
	if _, err := e.second(t, step.Handle, totpValue(e.wrongTOTP())); err == nil {
		t.Fatal("a wrong code signed in")
	}
	wantCounted(t, e.metrics, "wrong TOTP", "second_factor", counts{"totp invalid": 1})
	if _, err := e.second(t, step.Handle, recoveryValue("nope")); err == nil {
		t.Fatal("a wrong recovery code signed in")
	}
	wantCounted(t, e.metrics, "wrong recovery code", "second_factor", counts{"recovery_code invalid": 1})
	code := e.totpNow()
	if _, err := e.second(t, step.Handle, totpValue(code)); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "TOTP", "second_factor", counts{"totp ok": 1})
	step = e.password(t, "web", "")
	if _, err := e.second(t, step.Handle, totpValue(code)); err == nil {
		t.Fatal("a used code signed in")
	}
	wantCounted(t, e.metrics, "a used code", "second_factor", counts{"totp invalid": 1})
	if _, err := e.second(t, step.Handle, recoveryValue(mfaCodes[0])); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "recovery code", "second_factor", counts{"recovery_code ok": 1})

	// At L-11 no code is checked.
	step = e.password(t, "web", "")
	e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", e.accountID)
	if _, err := e.second(t, step.Handle, totpValue(e.totpNow())); codeOf(err) != domain.CodeRateLimited {
		t.Fatalf("at L-11: %v", err)
	}
	wantCounted(t, e.metrics, "at the failure limit", "second_factor", nil)
}

// TestSecondFactorRolledBackNotCounted: a right code whose operation fails or is refused was not
// used, so it does not count.
func TestSecondFactorRolledBackNotCounted(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.accountID)
	try := func(what string, answer, fail error) {
		t.Helper()
		p, err := e.reauth.Password(t.Context(), app.ReauthRequest{Current: cur, Meta: app.RequestMeta{IP: mfaIP},
			Proof: proof(mfaPassword, totpValue(e.totpNow())), Action: testAction})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.reauth.Do(t.Context(), p, func(context.Context, app.Reauthenticated) (error, error) {
			return answer, fail
		}); err == nil {
			t.Fatalf("%s: no error", what)
		}
		wantCounted(t, e.metrics, what, "second_factor", nil)
	}
	try("refused", &domain.Error{Code: domain.CodeMFAStateInvalid}, nil)
	try("failed", nil, errors.New("down"))
}

func TestSecondFactorCountedAtReauthentication(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.accountID)
	for _, c := range []struct {
		what string
		p    app.ReauthProof
		want counts
	}{
		{"wrong password", proof("nope", totpValue(e.totpNow())), nil},
		{"missing factor", proof(mfaPassword), nil},
		{"wrong TOTP", proof(mfaPassword, totpValue(e.wrongTOTP())), counts{"totp invalid": 1}},
		{"wrong recovery code", proof(mfaPassword, recoveryValue("nope")), counts{"recovery_code invalid": 1}},
		{"TOTP", proof(mfaPassword, totpValue(e.totpNow())), counts{"totp ok": 1}},
		{"recovery code", proof(mfaPassword, recoveryValue(mfaCodes[0])), counts{"recovery_code ok": 1}},
	} {
		_, _ = e.run(t, cur, c.p)
		wantCounted(t, e.metrics, c.what, "second_factor", c.want)
	}
}

func TestSecondFactorCountedAtReset(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t, withStepUp)
	token, s := e.started(t, mfaEmail)
	const pw = "a new passphrase entirely"
	if err := e.complete(t, s.FlowID, token, pw, totpValue(e.wrongTOTP()), nil); err == nil {
		t.Fatal("a wrong code reset the password")
	}
	wantCounted(t, e.metrics, "wrong TOTP", "second_factor", counts{"totp invalid": 1})
	if err := e.complete(t, s.FlowID, token, pw, recoveryValue(mfaCodes[0]), nil); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "recovery code", "second_factor", counts{"recovery_code ok": 1})

	// A code by SMS is a challenge, not a second factor.
	id := e.newAccount(t, "reset@example.org", false)
	e.addPhone(t, id, "+447400123987", true)
	token, s = e.started(t, "reset@example.org")
	code := e.stepUpCode(t)
	if err := e.complete(t, s.FlowID, token, pw, app.SecondFactorValue{}, notCode(code)); err == nil {
		t.Fatal("a wrong SMS code reset the password")
	}
	if err := e.complete(t, s.FlowID, token, pw, app.SecondFactorValue{}, code); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "SMS step-up", "second_factor", nil)
}

// TestSecondFactorEnrolmentNotCounted: a code that confirms a new factor checks none.
func TestSecondFactorEnrolmentNotCounted(t *testing.T) {
	t.Parallel()
	e := newEnrolEnv(t)
	en := e.started(t)
	if _, err := e.confirm(t, en.step.Handle, e.wrongCode(en.raw)); err == nil {
		t.Fatal("a wrong code confirmed")
	}
	if _, err := e.confirm(t, en.step.Handle, e.code(en.raw, 0)); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "enrolment", "second_factor", nil)
}

// TestSecondFactorChangesNotCounted: enabling and replacing TOTP check a code of the new factor alone;
// the current one, asked for to start a replacement, counts.
func TestSecondFactorChangesNotCounted(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.plainID)
	_, raw := e.enable(t, cur)
	if _, err := e.confirmEnable(t, cur, e.wrongCode(raw)); err == nil {
		t.Fatal("a wrong code confirmed")
	}
	if _, err := e.confirmEnable(t, cur, e.code(raw, 0)); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "enabled", "second_factor", nil)
	cur, _ = e.browser(t, e.accountID)
	r := e.startReplacement(t, cur)
	wantCounted(t, e.metrics, "a replacement started", "second_factor", counts{"totp ok": 1})
	if err := e.confirmWith(t, cur, r, e.wrongCode(r.raw)); err == nil {
		t.Fatal("a wrong code replaced the factor")
	}
	if err := e.confirmWith(t, cur, r, e.code(r.raw, 0)); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "replaced", "second_factor", nil)
}

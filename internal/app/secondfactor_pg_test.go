package app_test

import (
	"context"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/mfa"
)

// TestSecondFactorTOTP: a code within the skew is accepted once in its step (I-19); a code beyond
// the skew, a malformed one and an earlier step after a later one are wrong.
func TestSecondFactorTOTP(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	s := mfa.Step(e.clock.Now())
	for _, tc := range []struct {
		name string
		code flow.Secret
		ok   bool
	}{
		{"two steps back", totpAt(s - 2), false},
		{"two steps ahead", totpAt(s + 2), false},
		{"malformed", flow.Secret("12345a"), false},
		{"one step back", totpAt(s - 1), true},
		{"the same again", totpAt(s - 1), false},
		{"current", totpAt(s), true},
		{"current again", totpAt(s), false},
		{"one back after current", totpAt(s - 1), false},
		{"one ahead", totpAt(s + 1), true},
	} {
		kind, ok := e.verify(t, e.accountID, app.SecondFactorValue{TOTP: tc.code})
		if ok != tc.ok {
			t.Errorf("%s: ok = %v, want %v", tc.name, ok, tc.ok)
		}
		if ok && kind != flow.SecondTOTP {
			t.Errorf("%s: kind %q", tc.name, kind)
		}
	}
}

// TestSecondFactorTOTPUnconfirmed: a factor not yet confirmed does not pass.
func TestSecondFactorTOTPUnconfirmed(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	id := e.newAccount(t, "other@example.org", false)
	if ok, err := e.repo.StartTOTP(t.Context(), id, mfaSecret); err != nil || !ok {
		t.Fatalf("StartTOTP = %v, %v", ok, err)
	}
	if _, ok := e.verify(t, id, app.SecondFactorValue{TOTP: e.totpNow()}); ok {
		t.Error("unconfirmed factor passed")
	}
	if _, ok := e.verify(t, e.newAccount(t, "none@example.org", false), app.SecondFactorValue{TOTP: e.totpNow()}); ok {
		t.Error("account without a factor passed")
	}
}

// TestSecondFactorRecoveryCode: a recovery code, normalised, passes once (I-18) and sends the
// recovery-codes notice with the number left.
func TestSecondFactorRecoveryCode(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	for _, tc := range []struct {
		name string
		code string
		ok   bool
	}{
		{"malformed", "ABCDE-FGHU1", false},
		{"unknown", "ABCDE-FGH09", false},
		{"typed loosely", " abcde fgho1 ", true}, // O reads as 0
		{"the same again", "ABCDE-FGH01", false},
		{"another", "ABCDE-FGH03", true},
	} {
		kind, ok := e.verify(t, e.accountID, app.SecondFactorValue{RecoveryCode: flow.Secret(tc.code)})
		if ok != tc.ok {
			t.Errorf("%s: ok = %v, want %v", tc.name, ok, tc.ok)
		}
		if ok && kind != flow.SecondRecoveryCode {
			t.Errorf("%s: kind %q", tc.name, kind)
		}
	}
	got := e.notices(t, message.NoticeRecoveryCodes)
	if len(got) != 2 {
		t.Fatalf("notices %v, want 2", got)
	}
	for i, left := range []float64{2, 1} {
		if got[i]["change"] != "used" || got[i]["remaining_codes"] != left {
			t.Errorf("notice %d: %v, want change used, remaining_codes %v", i+1, got[i], left)
		}
	}
}

// TestSecondFactorValueOneOf: a value must hold exactly one factor.
func TestSecondFactorValueOneOf(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	for _, v := range []app.SecondFactorValue{{}, {TOTP: e.totpNow(), RecoveryCode: flow.Secret(mfaCodes[0])}} {
		err := e.uow.Do(t.Context(), func(ctx context.Context) error {
			a, err := e.repo.GetForUpdate(ctx, e.accountID)
			if err != nil {
				return err
			}
			_, _, err = e.factors.Verify(ctx, a, v)
			return err
		})
		if err == nil {
			t.Errorf("Verify(%v) accepted", v)
		}
	}
}

// TestSecondFactorFailSince: a failure that takes the account past L-11 reports when its window
// started, so the answer's Retry-After is the rest of that window; one below the limit does not.
func TestSecondFactorFailSince(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	got, err := e.factors.Fail(t.Context(), e.accountID, nil)
	if err != nil || got.Count != 1 || !got.Since.IsZero() {
		t.Fatalf("first failure: %+v, %v", got, err)
	}
	e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() - interval '50 minutes' WHERE id = ?",
		e.accountID)
	got, err = e.factors.Fail(t.Context(), e.accountID, nil)
	if err != nil || got.Count != 11 {
		t.Fatalf("eleventh failure: %+v, %v", got, err)
	}
	if d := time.Since(got.Since); d < 49*time.Minute || d > 51*time.Minute {
		t.Errorf("window started %v ago, want 50m", d)
	}
}

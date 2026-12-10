package app_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/mfa"
)

// password signs in with the password on client, presenting cookie, and returns the second
// step it answers.
func (e *mfaEnv) password(t *testing.T, client, cookie string) app.SignInStep {
	t.Helper()
	res, err := e.signIn.Password(t.Context(), app.SignInPassword{ClientID: client, Type: "email", Value: mfaEmail,
		Password: flow.Secret(mfaPassword), DeviceCookie: cookie, UserAgent: "First/1.0", IP: mfaIP})
	if err != nil {
		t.Fatal(err)
	}
	if res.Step == nil {
		t.Fatalf("password sign-in: %v, want a second step", res)
	}
	return *res.Step
}

// second sends the second step with v on the flow under handle.
func (e *mfaEnv) second(t *testing.T, handle flow.Secret, v app.SecondFactorValue) (app.SignedIn, error) {
	t.Helper()
	return e.signIn.SecondFactor(t.Context(), app.SignInSecondFactor{Handle: handle, Value: v,
		UserAgent: "Second/2.0", IP: mfaIP})
}

func totpValue(code flow.Secret) app.SecondFactorValue { return app.SecondFactorValue{TOTP: code} }

func recoveryValue(code string) app.SecondFactorValue {
	return app.SecondFactorValue{RecoveryCode: flow.Secret(code)}
}

// wrongTOTP is a well-formed code that matches no step within the skew of the fake clock.
func (e *mfaEnv) wrongTOTP() flow.Secret {
	s := mfa.Step(e.clock.Now())
	for n := 0; ; n++ {
		c := flow.Secret([]byte{byte('0' + n/100000%10), byte('0' + n/10000%10), byte('0' + n/1000%10),
			byte('0' + n/100%10), byte('0' + n/10%10), byte('0' + n%10)})
		if !bytes.Equal(c, totpAt(s-1)) && !bytes.Equal(c, totpAt(s)) && !bytes.Equal(c, totpAt(s+1)) {
			return c
		}
	}
}

// sessionRow is a session as stored.
type sessionRow struct {
	AMR       []string
	DeviceID  *uuid.UUID
	UserAgent string
}

func (e *mfaEnv) session(t *testing.T, id uuid.UUID) sessionRow {
	t.Helper()
	var (
		r   sessionRow
		amr string
	)
	err := e.su.QueryRowContext(t.Context(),
		"SELECT array_to_string(amr, ','), device_id, coalesce(user_agent, '') FROM sessions WHERE id = ?", id).
		Scan(&amr, &r.DeviceID, &r.UserAgent)
	if err != nil {
		t.Fatal(err)
	}
	r.AMR = strings.Split(amr, ",")
	return r
}

// flowState reads the flow's close columns and attempts as superuser.
func (e *mfaEnv) flowState(t *testing.T, id uuid.UUID) (completed, cancelled bool, reason string, attempts int) {
	t.Helper()
	err := e.su.QueryRowContext(t.Context(), `
		SELECT completed_at IS NOT NULL, cancelled_at IS NOT NULL, coalesce(close_reason, ''), attempts
		FROM flows WHERE id = ?`, id).Scan(&completed, &cancelled, &reason, &attempts)
	if err != nil {
		t.Fatal(err)
	}
	return completed, cancelled, reason, attempts
}

// checkDomainCode fails the test unless err is a *domain.Error with code.
func checkDomainCode(t *testing.T, what string, err error, code domain.Code) {
	t.Helper()
	_ = domainError(t, what, err, code)
}

// domainError fails the test unless err is a *domain.Error with code, and returns it.
func domainError(t *testing.T, what string, err error, code domain.Code) *domain.Error {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != code {
		t.Fatalf("%s: %v, want %s", what, err, code)
	}
	return de
}

// TestSignInSecondFactorTOTP: a TOTP code completes the sign-in with amr pwd, otp, mfa, the
// device of the first step and the second step's user agent; the flow is completed.
func TestSignInSecondFactorTOTP(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	cookie, device := e.deps.Devices.Issue()
	step := e.password(t, "web", cookie)
	if step.Code != app.StepMFARequired {
		t.Fatalf("step %s", step.Code)
	}
	signed, err := e.second(t, step.Handle, totpValue(e.totpNow()))
	if err != nil {
		t.Fatal(err)
	}
	s := e.session(t, signed.SessionID)
	if !slices.Equal(s.AMR, []string{"pwd", "otp", "mfa"}) {
		t.Errorf("amr %v", s.AMR)
	}
	if s.DeviceID == nil || *s.DeviceID != device || signed.DeviceCookie != "" {
		t.Errorf("device %v, new cookie %q; want %s carried from the first step", s.DeviceID, signed.DeviceCookie, device)
	}
	if s.UserAgent != "Second/2.0" {
		t.Errorf("user agent %q", s.UserAgent)
	}
	if completed, _, _, _ := e.flowState(t, step.FlowID); !completed {
		t.Error("flow not completed")
	}
	// The flow is done: its handle answers nothing more.
	_, err = e.second(t, step.Handle, totpValue(totpAt(mfa.Step(e.clock.Now())+1)))
	checkDomainCode(t, "completed flow", err, domain.CodeChallengeClosed)
}

// TestSignInSecondFactorOnce is T-31's second half through the sign-in: a recovery code
// completes it with amr pwd, rcode, mfa, once (I-18). T-31's first half: the TOTP code of a step
// already accepted is refused on a new flow (I-19).
func TestSignInSecondFactorOnce(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	code := e.totpNow()
	if _, err := e.second(t, e.password(t, "web", "").Handle, totpValue(code)); err != nil {
		t.Fatal(err)
	}
	_, err := e.second(t, e.password(t, "web", "").Handle, totpValue(code))
	checkDomainCode(t, "TOTP code again", err, domain.CodeCodeInvalid)

	signed, err := e.second(t, e.password(t, "web", "").Handle, recoveryValue(mfaCodes[1]))
	if err != nil {
		t.Fatal(err)
	}
	if s := e.session(t, signed.SessionID); !slices.Equal(s.AMR, []string{"pwd", "rcode", "mfa"}) {
		t.Errorf("amr %v", s.AMR)
	}
	_, err = e.second(t, e.password(t, "web", "").Handle, recoveryValue(mfaCodes[1]))
	checkDomainCode(t, "recovery code again", err, domain.CodeCodeInvalid)
}

// TestSignInSecondFactorAttempts checks L-10: wrong codes answer CODE_INVALID with the attempts
// left, the fifth closes the flow, and the right code after it finds the flow closed. No wrong
// code moves the account's version.
func TestSignInSecondFactorAttempts(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	step := e.password(t, "web", "")
	before := e.version(t, e.accountID)
	for i, left := range []int{4, 3, 2, 1} {
		v := totpValue(e.wrongTOTP())
		if i%2 == 1 {
			v = recoveryValue("ZZZZZ-ZZZZZ")
		}
		_, err := e.second(t, step.Handle, v)
		de := domainError(t, "wrong code", err, domain.CodeCodeInvalid)
		if de.AttemptsLeft == nil || *de.AttemptsLeft != left {
			t.Errorf("wrong code %d: attempts_left %v, want %d", i+1, de.AttemptsLeft, left)
		}
	}
	_, err := e.second(t, step.Handle, totpValue(e.wrongTOTP()))
	checkDomainCode(t, "fifth wrong code", err, domain.CodeChallengeClosed)
	_, err = e.second(t, step.Handle, totpValue(e.totpNow()))
	checkDomainCode(t, "right code after", err, domain.CodeChallengeClosed)
	if _, cancelled, reason, attempts := e.flowState(t, step.FlowID); !cancelled || reason != "attempts" || attempts != 5 {
		t.Errorf("flow: cancelled %v, reason %q, attempts %d", cancelled, reason, attempts)
	}
	if v := e.version(t, e.accountID); v != before {
		t.Errorf("version moved from %d to %d", before, v)
	}
}

// TestSignInSecondFactorT22 is T-22: the eleventh second-factor verification within the hour
// after ten failures, across flows and kinds, is refused with RATE_LIMITED, even with the right
// code, before any lock or check; once the window has ended the right code passes.
func TestSignInSecondFactorT22(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	flows := []app.SignInStep{e.password(t, "web", ""), e.password(t, "web", ""), e.password(t, "web", "")}
	for i, n := range []int{4, 4, 2} {
		for j := range n {
			v := totpValue(e.wrongTOTP())
			if j%2 == 1 {
				v = recoveryValue("ZZZZZ-ZZZZZ")
			}
			if _, err := e.second(t, flows[i].Handle, v); !hasDomainCode(err, domain.CodeCodeInvalid) {
				t.Fatalf("flow %d, wrong code %d: %v", i+1, j+1, err)
			}
		}
	}
	locks := e.accounts.count()
	_, err := e.second(t, flows[2].Handle, totpValue(e.totpNow()))
	de := domainError(t, "eleventh", err, domain.CodeRateLimited)
	if de.RetryAfter <= 0 || de.RetryAfter > time.Hour {
		t.Errorf("Retry-After %s", de.RetryAfter)
	}
	if n := e.accounts.count(); n != locks {
		t.Errorf("the refused request locked the account %d times", n-locks)
	}
	_, err = e.second(t, flows[2].Handle, recoveryValue(mfaCodes[0]))
	checkDomainCode(t, "eleventh, recovery code", err, domain.CodeRateLimited)

	e.exec(t, "UPDATE accounts SET factor_failures_since = now() - interval '61 minutes' WHERE id = ?", e.accountID)
	if _, err := e.second(t, flows[2].Handle, totpValue(e.totpNow())); err != nil {
		t.Errorf("after the window: %v", err)
	}
}

// TestSignInSecondFactorLimitUnderLock: failures that reach L-11 between the unlocked check and
// the account lock refuse the request under the lock, accepting no code.
func TestSignInSecondFactorLimitUnderLock(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	step := e.password(t, "web", "")
	e.accounts.mu.Lock()
	e.accounts.before = func() {
		e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", e.accountID)
	}
	e.accounts.mu.Unlock()
	code := e.totpNow()
	_, err := e.second(t, step.Handle, totpValue(code))
	checkDomainCode(t, "limited under the lock", err, domain.CodeRateLimited)
	if completed, cancelled, _, _ := e.flowState(t, step.FlowID); completed || cancelled {
		t.Error("flow closed")
	}
	e.accounts.mu.Lock()
	e.accounts.before = nil
	e.accounts.mu.Unlock()
	e.exec(t, "UPDATE accounts SET factor_failures = 0, factor_failures_since = NULL WHERE id = ?", e.accountID)
	if _, err := e.second(t, step.Handle, totpValue(code)); err != nil {
		t.Errorf("the code was used by the refused request: %v", err)
	}
}

// TestSignInSecondFactorNotThisStep: an unknown handle, a sign-in flow at enrolment and a flow of
// another kind answer the same CHALLENGE_CLOSED (I-20), counting nothing.
func TestSignInSecondFactorNotThisStep(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	enrol := e.newAccount(t, "enrol@example.org", false)
	res, err := e.signIn.Password(t.Context(), app.SignInPassword{ClientID: "secure", Type: "email",
		Value: "enrol@example.org", Password: flow.Secret(mfaPassword), IP: mfaIP})
	if err != nil || res.Step == nil || res.Step.Code != app.StepMFAEnrolmentRequired {
		t.Fatalf("enrolment sign-in: %v, %v", res, err)
	}
	other := flow.Secret(strings.Repeat("h", 43))
	sum := sha256.Sum256(other)
	h := sum[:]
	e.do(t, func(ctx context.Context) error {
		if _, err := e.repo.GetForUpdate(ctx, e.accountID); err != nil {
			return err
		}
		return e.flows.Open(ctx, flow.NewFlow{ID: uuid.Must(uuid.NewV7()), Kind: flow.KindTOTPReplacement,
			AccountID: e.accountID, ClientID: "web", HandleHash: h, State: flow.TOTPReplacementState{},
			ExpiresAt: time.Now().Add(time.Hour)})
	})
	var details []string
	for name, handle := range map[string]flow.Secret{
		"unknown": flow.Secret(strings.Repeat("u", 43)), "enrolment": res.Step.Handle, "other kind": other,
	} {
		hits := e.limiter.Hits(app.RuleVerifyIP, mfaIP.String())
		_, err := e.second(t, handle, totpValue(e.totpNow()))
		de := domainError(t, name, err, domain.CodeChallengeClosed)
		details = append(details, de.Detail)
		if n := e.limiter.Hits(app.RuleVerifyIP, mfaIP.String()); n != hits+1 {
			t.Errorf("%s: verify_ip hits %d, want %d (L-12 counts before the flow is found)", name, n, hits+1)
		}
	}
	slices.Sort(details)
	if len(slices.Compact(details)) != 1 {
		t.Errorf("details differ: %q", details)
	}
	for _, id := range []uuid.UUID{e.accountID, enrol} {
		if a, _ := e.repo.Get(t.Context(), id); a.FactorFailures != 0 {
			t.Errorf("account %s: %d failures counted", id, a.FactorFailures)
		}
	}
}

// TestSignInSecondFactorVerifyIP: L-12 counts every request first; once it refuses, nothing is
// read or counted.
func TestSignInSecondFactorVerifyIP(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	step := e.password(t, "web", "")
	if _, err := e.second(t, step.Handle, totpValue(e.wrongTOTP())); !hasDomainCode(err, domain.CodeCodeInvalid) {
		t.Fatal(err)
	}
	if n := e.limiter.Hits(app.RuleVerifyIP, mfaIP.String()); n != 1 {
		t.Errorf("verify_ip hits %d, want 1", n)
	}
	rules := map[app.Rule]app.RateLimit{}
	for _, r := range app.Rules() {
		rules[r] = app.RateLimit{Limit: 1000, Window: time.Hour}
	}
	rules[app.RuleVerifyIP] = app.RateLimit{Limit: 1, Window: time.Hour}
	limits, err := app.NewRateLimits(e.limiter, rules)
	if err != nil {
		t.Fatal(err)
	}
	d := e.deps
	d.Limits = limits
	if e.signIn, err = app.NewSignIn(d, e.opts); err != nil {
		t.Fatal(err)
	}
	locks := e.accounts.count()
	_, err = e.second(t, step.Handle, totpValue(e.wrongTOTP()))
	checkDomainCode(t, "over L-12", err, domain.CodeRateLimited)
	if _, _, _, attempts := e.flowState(t, step.FlowID); attempts != 1 {
		t.Errorf("attempts %d, want 1", attempts)
	}
	if n := e.accounts.count(); n != locks {
		t.Error("the refused request locked the account")
	}
	_, err = e.second(t, flow.Secret(strings.Repeat("u", 43)), totpValue(e.wrongTOTP()))
	checkDomainCode(t, "unknown handle over L-12", err, domain.CodeRateLimited)
}

// TestSignInSecondFactorAudit: a wrong code is audited sign_in.second_factor with its code, kind
// and flow, and no code or handle reaches the audit or the logs.
func TestSignInSecondFactorAudit(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	step := e.password(t, "web", "")
	wrong := e.wrongTOTP()
	if _, err := e.second(t, step.Handle, totpValue(wrong)); !hasDomainCode(err, domain.CodeCodeInvalid) {
		t.Fatal(err)
	}
	if _, err := e.second(t, step.Handle, recoveryValue("ZZZZZ-ZZZZZ")); !hasDomainCode(err, domain.CodeCodeInvalid) {
		t.Fatal(err)
	}
	rows, err := e.su.QueryContext(t.Context(), `
		SELECT outcome, details->>'code', details->>'factor', details->>'flow_id', details::text
		FROM auth_audit WHERE action = 'sign_in.second_factor' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var factors []string
	for rows.Next() {
		var outcome, code, factor, flowID, all string
		if err := rows.Scan(&outcome, &code, &factor, &flowID, &all); err != nil {
			t.Fatal(err)
		}
		if outcome != "failure" || code != string(domain.CodeCodeInvalid) || flowID != step.FlowID.String() {
			t.Errorf("audit: %s %s %s", outcome, code, flowID)
		}
		for _, s := range []string{string(wrong), "ZZZZZ", string(step.Handle)} {
			if strings.Contains(all, s) {
				t.Errorf("audit details hold %q", s)
			}
		}
		factors = append(factors, factor)
	}
	if !slices.Equal(factors, []string{"totp", "recovery_code"}) {
		t.Errorf("audited factors %v", factors)
	}
	logs := e.logs.String()
	for _, s := range []string{string(wrong), "ZZZZZ", string(step.Handle)} {
		if strings.Contains(logs, s) {
			t.Errorf("logs hold %q", s)
		}
	}
}

// TestSignInSecondFactorRefusedUnderLock: an account whose sign-in is refused since the first
// step (here back to pending) is refused under the lock before any code is checked: the refusal
// is audited sign_in.second_factor, nothing is counted and the code stays unused.
func TestSignInSecondFactorRefusedUnderLock(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	step := e.password(t, "web", "")
	e.exec(t, "UPDATE accounts SET status = 'pending' WHERE id = ?", e.accountID)
	code := e.totpNow()
	_, err := e.second(t, step.Handle, totpValue(code))
	checkDomainCode(t, "pending account", err, domain.CodeRegistrationIncomplete)

	var n int
	if err := e.su.QueryRowContext(t.Context(), `
		SELECT count(*) FROM auth_audit WHERE action = 'sign_in.second_factor' AND outcome = 'failure'
		  AND details->>'code' = ? AND details->>'flow_id' = ?`,
		string(domain.CodeRegistrationIncomplete), step.FlowID.String()).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("%d audit rows for the refusal, want 1", n)
	}
	if a, _ := e.repo.Get(t.Context(), e.accountID); a.FactorFailures != 0 {
		t.Errorf("%d failures counted", a.FactorFailures)
	}
	if completed, cancelled, _, attempts := e.flowState(t, step.FlowID); completed || cancelled || attempts != 0 {
		t.Errorf("flow completed %v, cancelled %v, attempts %d", completed, cancelled, attempts)
	}
	e.exec(t, "UPDATE accounts SET status = 'active' WHERE id = ?", e.accountID)
	if _, err := e.second(t, step.Handle, totpValue(code)); err != nil {
		t.Errorf("the code was used by the refused request: %v", err)
	}
}

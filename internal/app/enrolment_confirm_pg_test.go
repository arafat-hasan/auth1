package app_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/mfa"
)

// enrolled is an enrolment the test started: its step and the setup Start answered.
type enrolled struct {
	step  app.SignInStep
	setup app.TOTPSetup
	raw   []byte // the secret
}

// started signs in on secure and starts enrolment.
func (e *enrolEnv) started(t *testing.T) enrolled {
	t.Helper()
	step := e.enrolStep(t)
	s := e.start(t, step.Handle)
	return enrolled{step: step, setup: s, raw: secretOf(t, s)}
}

// code is the secret's code for the fake clock's step plus offset.
func (e *enrolEnv) code(raw []byte, offset int64) flow.Secret {
	return fmt.Appendf(nil, "%06d", mfa.Code(raw, mfa.Step(e.clock.Now())+offset, 6))
}

// wrongCode is a well-formed code that matches no step within the skew for raw.
func (e *enrolEnv) wrongCode(raw []byte) flow.Secret {
	for n := 0; ; n++ {
		c := fmt.Appendf(nil, "%06d", n)
		if !bytes.Equal(c, e.code(raw, -1)) && !bytes.Equal(c, e.code(raw, 0)) && !bytes.Equal(c, e.code(raw, 1)) {
			return c
		}
	}
}

func (e *enrolEnv) confirm(t *testing.T, handle, code flow.Secret) (app.Enrolled, error) {
	t.Helper()
	return e.enrol.Confirm(t.Context(), app.ConfirmEnrolment{Handle: handle, Code: code, IP: mfaIP})
}

// recoveryMACs returns the account's stored recovery-code MACs.
func (e *enrolEnv) recoveryMACs(t *testing.T) [][]byte {
	t.Helper()
	rows, err := e.su.QueryContext(t.Context(), "SELECT code_mac FROM recovery_codes WHERE account_id = ? ORDER BY id", e.plainID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out [][]byte
	for rows.Next() {
		var m []byte
		if err := rows.Scan(&m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

var shownCode = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$`)

// TestEnrolmentConfirm: the first code confirms the factor at its step, creates 10 recovery
// codes stored as MACs, writes the notice and account.mfa_enrolled (via sign_in), completes the
// flow and signs in with amr ["pwd","otp","mfa"].
func TestEnrolmentConfirm(t *testing.T) {
	e := newEnrolEnv(t)
	en := e.started(t)
	got, err := e.confirm(t, en.step.Handle, e.code(en.raw, 0))
	if err != nil {
		t.Fatal(err)
	}
	if s := e.session(t, got.SignedIn.SessionID); !slices.Equal(s.AMR, []string{"pwd", "otp", "mfa"}) {
		t.Errorf("amr %v", s.AMR)
	}
	if len(got.RecoveryCodes) != 10 {
		t.Fatalf("%d recovery codes", len(got.RecoveryCodes))
	}
	macs := e.recoveryMACs(t)
	if len(macs) != 10 {
		t.Fatalf("%d stored codes", len(macs))
	}
	seen := map[string]bool{}
	for _, c := range got.RecoveryCodes {
		if !shownCode.MatchString(c) || seen[c] {
			t.Errorf("code %q (repeated %t)", c, seen[c])
		}
		seen[c] = true
		n, _ := mfa.NormaliseRecoveryCode([]byte(c))
		want := e.mac.RecoveryCode(e.plainID, n)
		if !slices.ContainsFunc(macs, func(m []byte) bool { return bytes.Equal(m, want) }) {
			t.Errorf("code %q has no stored MAC", c)
		}
	}
	row, _ := e.factorRow(t, e.plainID)
	if !row.Confirmed || row.LastStep == nil || *row.LastStep != mfa.Step(e.clock.Now()) {
		t.Errorf("factor %+v", row)
	}
	if completed, _, _, _ := e.flowState(t, en.step.FlowID); !completed {
		t.Error("flow not completed")
	}
	evs := e.events(t, e.plainID, app.EventMFAEnrolled)
	if len(evs) != 1 || evs[0].Data["via"] != "sign_in" || evs[0].Data["account_id"] != e.plainID.String() {
		t.Errorf("events %+v", evs)
	}
	if n := e.notices(t, message.NoticeMFAChanged); len(n) != 1 || n[0]["change"] != "enrolled" {
		t.Errorf("notices %v", n)
	}
	if a := e.audits(t, "mfa.enrol"); len(a) != 1 || a[0]["outcome"] != "success" {
		t.Errorf("audit %v", a)
	}
	if n := e.sessions(t, e.plainID); n != 1 {
		t.Errorf("%d sessions", n)
	}
}

// TestEnrolmentConfirmWrongCode: a wrong code issues no session, confirms nothing, creates no
// codes and emits nothing (I-16); it counts against the flow and the account, and the fifth
// closes the flow.
func TestEnrolmentConfirmWrongCode(t *testing.T) {
	e := newEnrolEnv(t)
	en := e.started(t)
	_, err := e.confirm(t, en.step.Handle, e.wrongCode(en.raw))
	if de := domainError(t, "wrong code", err, domain.CodeCodeInvalid); de.AttemptsLeft == nil || *de.AttemptsLeft != 4 {
		t.Errorf("attempts left %v", de.AttemptsLeft)
	}
	if n := e.sessions(t, e.plainID); n != 0 {
		t.Errorf("%d sessions after a wrong code (I-16)", n)
	}
	if row, _ := e.factorRow(t, e.plainID); row.Confirmed {
		t.Error("factor confirmed")
	}
	if n := len(e.recoveryMACs(t)); n != 0 {
		t.Errorf("%d codes", n)
	}
	if n := len(e.events(t, e.plainID, app.EventMFAEnrolled)); n != 0 {
		t.Errorf("%d events", n)
	}
	if n := len(e.notices(t, message.NoticeMFAChanged)); n != 0 {
		t.Errorf("%d notices", n)
	}
	if a, _ := e.repo.Get(t.Context(), e.plainID); a.FactorFailures != 1 {
		t.Errorf("%d failures", a.FactorFailures)
	}
	for range 3 {
		_, err = e.confirm(t, en.step.Handle, e.wrongCode(en.raw))
		checkDomainCode(t, "wrong code", err, domain.CodeCodeInvalid)
	}
	_, err = e.confirm(t, en.step.Handle, e.wrongCode(en.raw))
	checkDomainCode(t, "fifth wrong code", err, domain.CodeChallengeClosed)
	_, err = e.confirm(t, en.step.Handle, e.code(en.raw, 0))
	checkDomainCode(t, "right code on the closed flow", err, domain.CodeChallengeClosed)
	if n := e.sessions(t, e.plainID); n != 0 {
		t.Errorf("%d sessions (I-16)", n)
	}
}

// TestEnrolmentConfirmWithoutStart: with no secret started there is nothing to verify the code
// against: CHALLENGE_CLOSED, counted neither on the flow nor on the account.
func TestEnrolmentConfirmWithoutStart(t *testing.T) {
	e := newEnrolEnv(t)
	step := e.enrolStep(t)
	_, err := e.confirm(t, step.Handle, flow.Secret("123456"))
	checkDomainCode(t, "confirm before start", err, domain.CodeChallengeClosed)
	if _, _, _, attempts := e.flowState(t, step.FlowID); attempts != 0 {
		t.Errorf("flow attempts %d", attempts)
	}
	if a, _ := e.repo.Get(t.Context(), e.plainID); a.FactorFailures != 0 {
		t.Errorf("%d failures", a.FactorFailures)
	}
}

// TestEnrolmentConfirmConfirmedMeanwhile: a factor confirmed since Start (self-service on another
// device) leaves nothing to confirm: CHALLENGE_CLOSED, not counted, no session, and the factor as
// it was.
func TestEnrolmentConfirmConfirmedMeanwhile(t *testing.T) {
	e := newEnrolEnv(t)
	en := e.started(t)
	if ok, err := e.repo.ConfirmTOTP(t.Context(), e.plainID, mfa.Step(e.clock.Now())-10); err != nil || !ok {
		t.Fatal(ok, err)
	}
	before, _ := e.factorRow(t, e.plainID)
	_, err := e.confirm(t, en.step.Handle, e.code(en.raw, 0))
	checkDomainCode(t, "confirmed meanwhile", err, domain.CodeChallengeClosed)
	if after, _ := e.factorRow(t, e.plainID); *after.LastStep != *before.LastStep {
		t.Errorf("last step %d, was %d", *after.LastStep, *before.LastStep)
	}
	if a, _ := e.repo.Get(t.Context(), e.plainID); a.FactorFailures != 0 {
		t.Errorf("%d failures", a.FactorFailures)
	}
	if n := e.sessions(t, e.plainID); n != 0 {
		t.Errorf("%d sessions", n)
	}
}

// TestEnrolmentConfirmNextStep: a code from the next step within the skew confirms the factor at
// that step, not the clock's, so the same code is refused at the next sign-in's second factor
// (I-19).
func TestEnrolmentConfirmNextStep(t *testing.T) {
	e := newEnrolEnv(t)
	en := e.started(t)
	code := e.code(en.raw, 1)
	if _, err := e.confirm(t, en.step.Handle, code); err != nil {
		t.Fatal(err)
	}
	if row, _ := e.factorRow(t, e.plainID); row.LastStep == nil || *row.LastStep != mfa.Step(e.clock.Now())+1 {
		t.Fatalf("factor %+v, want last step %d", row, mfa.Step(e.clock.Now())+1)
	}
	res, err := e.signIn.Password(t.Context(), app.SignInPassword{ClientID: "web", Type: "email", Value: enrolEmail,
		Password: flow.Secret(mfaPassword), IP: mfaIP})
	if err != nil || res.Step == nil {
		t.Fatalf("sign-in after enrolment: %+v, %v", res, err)
	}
	_, err = e.second(t, res.Step.Handle, totpValue(code))
	checkDomainCode(t, "the confirming code again", err, domain.CodeCodeInvalid)
}

// TestEnrolmentConfirmNotThisStep: like Start, a handle that is not a sign_in flow at enrolment
// answers CHALLENGE_CLOSED (I-20), after L-12 has counted the attempt, with the refusal audited
// and nothing counted on the account.
func TestEnrolmentConfirmNotThisStep(t *testing.T) {
	e := newEnrolEnv(t)
	for _, tc := range []struct {
		name   string
		handle func(t *testing.T) flow.Secret
	}{
		{"second factor", func(t *testing.T) flow.Secret { return e.password(t, "secure", "").Handle }},
		{"no flow", func(*testing.T) flow.Secret { return flow.Secret(strings.Repeat("A", 43)) }},
		{"expired", func(t *testing.T) flow.Secret {
			en := e.started(t)
			e.exec(t, "UPDATE flows SET expires_at = now() - interval '1 second' WHERE id = ?", en.step.FlowID)
			return en.step.Handle
		}},
		{"registration", func(t *testing.T) flow.Secret {
			en := e.started(t)
			e.exec(t, `UPDATE flows SET kind = 'registration', state = '{"pending_types":[]}' WHERE id = ?`, en.step.FlowID)
			return en.step.Handle
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handle := tc.handle(t)
			hits := e.limiter.Hits(app.RuleVerifyIP, mfaIP.String())
			audits := len(e.audits(t, "mfa.enrol"))
			_, err := e.confirm(t, handle, flow.Secret("123456"))
			checkDomainCode(t, "confirm", err, domain.CodeChallengeClosed)
			if n := e.limiter.Hits(app.RuleVerifyIP, mfaIP.String()); n != hits+1 {
				t.Errorf("verify_ip hits %d, want %d", n, hits+1)
			}
			if a := e.audits(t, "mfa.enrol"); len(a) != audits+1 || a[len(a)-1]["code"] != "CHALLENGE_CLOSED" {
				t.Errorf("audit %v", a)
			}
			if a, _ := e.repo.Get(t.Context(), e.plainID); a.FactorFailures != 0 {
				t.Errorf("%d failures", a.FactorFailures)
			}
		})
	}
}

// downUoW is a database that hands out no transaction: UNAVAILABLE, as postgres.UnitOfWork
// answers an acquire timeout or a failed BEGIN.
type downUoW struct{}

func (downUoW) Do(context.Context, func(context.Context) error) error {
	return fmt.Errorf("begin transaction: %w", &domain.Error{Code: domain.CodeUnavailable, Detail: "down"})
}

// TestEnrolmentStoreDownNotAudited: a transaction the database cannot open is a failure
// (UNAVAILABLE), not a refusal: neither Start nor Confirm audits it.
func TestEnrolmentStoreDownNotAudited(t *testing.T) {
	e := newEnrolEnv(t)
	en := e.started(t)
	d := e.enrolDep
	d.UnitOfWork = downUoW{}
	enrol, err := app.NewEnrolment(d, e.enrolOpt)
	if err != nil {
		t.Fatal(err)
	}
	starts := len(e.audits(t, "sign_in.enrolment_start"))
	_, err = enrol.Start(t.Context(), app.StartEnrolment{Handle: en.step.Handle, IP: mfaIP})
	checkDomainCode(t, "start", err, domain.CodeUnavailable)
	_, err = enrol.Confirm(t.Context(), app.ConfirmEnrolment{Handle: en.step.Handle, Code: e.code(en.raw, 0), IP: mfaIP})
	checkDomainCode(t, "confirm", err, domain.CodeUnavailable)
	if n := len(e.audits(t, "sign_in.enrolment_start")); n != starts {
		t.Errorf("%d start audits, want %d", n, starts)
	}
	if a := e.audits(t, "mfa.enrol"); len(a) != 0 {
		t.Errorf("confirm audits %v", a)
	}
}

// failAccess fails every issue.
type failAccess struct{}

func (failAccess) Issue(app.AccessGrant) (app.AccessToken, error) {
	return app.AccessToken{}, errors.New("signer down")
}

// TestEnrolmentConfirmAtomic: when the sign-in cannot complete (the issuer fails), nothing of the
// confirmation stands: factor unconfirmed, no codes, no event, no notice, no session (G-4).
func TestEnrolmentConfirmAtomic(t *testing.T) {
	e := newEnrolEnv(t)
	en := e.started(t)
	d := e.deps
	d.Access = failAccess{}
	signIn, err := app.NewSignIn(d, e.opts)
	if err != nil {
		t.Fatal(err)
	}
	ed := e.enrolDep
	ed.SignIn = signIn
	enrol, err := app.NewEnrolment(ed, e.enrolOpt)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := enrol.Confirm(t.Context(), app.ConfirmEnrolment{Handle: en.step.Handle, Code: e.code(en.raw, 0), IP: mfaIP}); err == nil {
		t.Fatal("confirm succeeded with a failing issuer")
	}
	if row, _ := e.factorRow(t, e.plainID); row.Confirmed || row.LastStep != nil {
		t.Errorf("factor %+v", row)
	}
	if n := len(e.recoveryMACs(t)); n != 0 {
		t.Errorf("%d codes", n)
	}
	if n := len(e.events(t, e.plainID, app.EventMFAEnrolled)); n != 0 {
		t.Errorf("%d events", n)
	}
	if n := len(e.notices(t, message.NoticeMFAChanged)); n != 0 {
		t.Errorf("%d notices", n)
	}
	if n := e.sessions(t, e.plainID); n != 0 {
		t.Errorf("%d sessions", n)
	}
	if completed, cancelled, _, _ := e.flowState(t, en.step.FlowID); completed || cancelled {
		t.Error("flow closed")
	}
}

// TestEnrolmentStepNotReused: the code that confirmed the factor is not accepted again by a
// sign-in's second factor (I-19); the next step's code is.
func TestEnrolmentStepNotReused(t *testing.T) {
	e := newEnrolEnv(t)
	en := e.started(t)
	code := e.code(en.raw, 0)
	if _, err := e.confirm(t, en.step.Handle, code); err != nil {
		t.Fatal(err)
	}
	res, err := e.signIn.Password(t.Context(), app.SignInPassword{ClientID: "web", Type: "email", Value: enrolEmail,
		Password: flow.Secret(mfaPassword), IP: mfaIP})
	if err != nil || res.Step == nil || res.Step.Code != app.StepMFARequired {
		t.Fatalf("sign-in after enrolment: %+v, %v", res, err)
	}
	_, err = e.second(t, res.Step.Handle, totpValue(code))
	checkDomainCode(t, "the confirming code again", err, domain.CodeCodeInvalid)
	if _, err := e.second(t, res.Step.Handle, totpValue(e.code(en.raw, 1))); err != nil {
		t.Errorf("the next step's code: %v", err)
	}
}

// TestEnrolmentRecoveryCodeOnce: a recovery code the confirmation returned signs in once (I-18).
func TestEnrolmentRecoveryCodeOnce(t *testing.T) {
	e := newEnrolEnv(t)
	en := e.started(t)
	got, err := e.confirm(t, en.step.Handle, e.code(en.raw, 0))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []domain.Code{"", domain.CodeCodeInvalid} {
		res, err := e.signIn.Password(t.Context(), app.SignInPassword{ClientID: "web", Type: "email", Value: enrolEmail,
			Password: flow.Secret(mfaPassword), IP: mfaIP})
		if err != nil || res.Step == nil {
			t.Fatal(res, err)
		}
		_, err = e.second(t, res.Step.Handle, recoveryValue(got.RecoveryCodes[0]))
		if want == "" && err != nil {
			t.Fatalf("use %d: %v", i, err)
		} else if want != "" {
			checkDomainCode(t, "second use", err, want)
		}
	}
}

// TestEnrolmentConfirmLimits: L-12 counts every confirmation first; at L-11 the confirmation is
// refused before any code is checked, and nothing is counted on the flow.
func TestEnrolmentConfirmLimits(t *testing.T) {
	e := newEnrolEnv(t)
	en := e.started(t)
	if _, err := e.confirm(t, en.step.Handle, e.wrongCode(en.raw)); !hasDomainCode(err, domain.CodeCodeInvalid) {
		t.Fatal(err)
	}
	if n := e.limiter.Hits(app.RuleVerifyIP, mfaIP.String()); n != 1 {
		t.Errorf("verify_ip hits %d", n)
	}
	e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", e.plainID)
	_, err := e.confirm(t, en.step.Handle, e.code(en.raw, 0))
	checkDomainCode(t, "at L-11", err, domain.CodeRateLimited)
	if _, _, _, attempts := e.flowState(t, en.step.FlowID); attempts != 1 {
		t.Errorf("flow attempts %d", attempts)
	}
	if row, _ := e.factorRow(t, e.plainID); row.Confirmed {
		t.Error("confirmed while limited")
	}
}

// TestEnrolmentConfirmDecidedUnderLock: an account no longer allowed to sign in is refused under
// the lock before the code is checked: nothing confirmed or counted.
func TestEnrolmentConfirmDecidedUnderLock(t *testing.T) {
	e := newEnrolEnv(t)
	en := e.started(t)
	e.exec(t, "UPDATE accounts SET status = 'pending' WHERE id = ?", e.plainID)
	_, err := e.confirm(t, en.step.Handle, e.code(en.raw, 0))
	checkDomainCode(t, "pending account", err, domain.CodeRegistrationIncomplete)
	if row, _ := e.factorRow(t, e.plainID); row.Confirmed {
		t.Error("factor confirmed")
	}
	if a, _ := e.repo.Get(t.Context(), e.plainID); a.FactorFailures != 0 {
		t.Errorf("%d failures", a.FactorFailures)
	}
	e.exec(t, "UPDATE accounts SET status = 'active' WHERE id = ?", e.plainID)
	if _, err := e.confirm(t, en.step.Handle, e.code(en.raw, 0)); err != nil {
		t.Errorf("the code was used by the refused request: %v", err)
	}
}

// TestEnrolmentConfirmConcurrent: two confirmations with the right code at once: one session.
func TestEnrolmentConfirmConcurrent(t *testing.T) {
	e := newEnrolEnv(t)
	en := e.started(t)
	code := e.code(en.raw, 0)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Go(func() { _, errs[i] = e.confirm(t, en.step.Handle, code) })
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Errorf("%d confirmations succeeded: %v", ok, errs)
	}
	for _, err := range errs {
		if err != nil {
			checkDomainCode(t, "the other confirmation", err, domain.CodeChallengeClosed)
		}
	}
	if a, _ := e.repo.Get(t.Context(), e.plainID); a.FactorFailures != 0 {
		t.Errorf("%d failures", a.FactorFailures)
	}
	if n := e.sessions(t, e.plainID); n != 1 {
		t.Errorf("%d sessions", n)
	}
	if n := len(e.events(t, e.plainID, app.EventMFAEnrolled)); n != 1 {
		t.Errorf("%d events", n)
	}
}

// TestEnrolmentNoSecretsStored: after start and confirm, neither the secret (raw or base32), the
// URI, the code nor any recovery code (as shown or normalised) is in the audit, the outbox or the
// log (G-6).
func TestEnrolmentNoSecretsStored(t *testing.T) {
	e := newEnrolEnv(t)
	en := e.started(t)
	code := e.code(en.raw, 0)
	if _, err := e.confirm(t, en.step.Handle, e.wrongCode(en.raw)); err == nil {
		t.Fatal("wrong code accepted")
	}
	got, err := e.confirm(t, en.step.Handle, code)
	if err != nil {
		t.Fatal(err)
	}
	var dump strings.Builder
	for _, q := range []string{"SELECT details::text FROM auth_audit", "SELECT body::text FROM outbox"} {
		rows, err := e.su.QueryContext(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			dump.WriteString(s + "\n")
		}
		_ = rows.Close()
	}
	dump.WriteString(e.logs.String())
	secrets := []string{en.setup.Secret, en.setup.URI, string(en.raw), string(code), "otpauth"}
	for _, c := range got.RecoveryCodes {
		secrets = append(secrets, c, strings.ReplaceAll(c, "-", ""))
	}
	for _, s := range secrets {
		if strings.Contains(dump.String(), s) {
			t.Errorf("%q is stored or logged", s)
		}
	}
}

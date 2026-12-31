package app_test

import (
	"crypto/sha256"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// verify sends the code under handle, from a native call.
func (e *otpEnv) verify(t *testing.T, handle, code flow.Secret) (app.SignInResult, error) {
	t.Helper()
	return e.signIn.VerifyOTP(t.Context(), app.VerifySignInOTP{Handle: handle, Code: code, UserAgent: "Code/1.0", IP: mfaIP})
}

// passes verifies c's code, which must be right.
func (e *otpEnv) passes(t *testing.T, c code) app.SignInResult {
	t.Helper()
	res, err := e.verify(t, c.Handle, c.code)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// wantCodeInvalid checks that err is the one answer of every code that does not sign in.
func wantCodeInvalid(t *testing.T, what string, err error) {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) {
		t.Fatalf("%s: %v; want CODE_INVALID", what, err)
	}
	if diff := cmp.Diff(&domain.Error{Code: domain.CodeCodeInvalid, Detail: "the code is wrong"}, de); diff != "" {
		t.Errorf("%s (-want +got):\n%s", what, diff)
	}
}

// TestVerifyOTPUniform: every code and handle that does not sign in gets one answer, equal in
// every field to a made-up handle's (I-20), and opens no session.
func TestVerifyOTPUniform(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		failed string // the audit's reason
		try    func(t *testing.T, e *otpEnv, c code) error
	}{
		"unknown handle": {"handle", func(t *testing.T, e *otpEnv, c code) error {
			_, err := e.verify(t, flow.Secret("made-up"), c.code)
			return err
		}},
		"wrong code": {"code", func(t *testing.T, e *otpEnv, c code) error {
			_, err := e.verify(t, c.Handle, notCode(c.code))
			return err
		}},
		"last wrong code": {"code", func(t *testing.T, e *otpEnv, c code) error {
			for range 2 {
				_, err := e.verify(t, c.Handle, notCode(c.code))
				wantCodeInvalid(t, "wrong", err)
			}
			_, err := e.verify(t, c.Handle, notCode(c.code))
			return err
		}},
		"exhausted, right code": {"closed", func(t *testing.T, e *otpEnv, c code) error {
			for range 3 {
				_, err := e.verify(t, c.Handle, notCode(c.code))
				wantCodeInvalid(t, "wrong", err)
			}
			_, err := e.verify(t, c.Handle, c.code)
			return err
		}},
		"expired code": {"closed", func(t *testing.T, e *otpEnv, c code) error {
			e.expireCode(t)
			_, err := e.verify(t, c.Handle, c.code)
			return err
		}},
		"expired flow": {"handle", func(t *testing.T, e *otpEnv, c code) error {
			e.exec(t, "UPDATE flows SET created_at = created_at - interval '1 hour', expires_at = now() - interval '1 second' WHERE id = ?", c.flowID)
			_, err := e.verify(t, c.Handle, c.code)
			return err
		}},
		"foreign origin": {"origin", func(t *testing.T, e *otpEnv, c code) error {
			_, err := e.signIn.VerifyOTP(t.Context(), app.VerifySignInOTP{Handle: c.Handle, Code: c.code, Origin: otherOrigin, IP: mfaIP})
			if ch := e.challenge(t, c.flowID, flow.PurposeSignIn); ch.Closed {
				t.Error("a foreign origin used the code")
			}
			return err
		}},
		"client without codes now": {"client", func(t *testing.T, e *otpEnv, c code) error {
			cl := e.opts.Clients["sms-optional"]
			cl.OTP = ""
			e.opts.Clients["sms-optional"] = cl
			e.rebuild(t)
			_, err := e.verify(t, c.Handle, c.code)
			return err
		}},
		"client gone": {"client", func(t *testing.T, e *otpEnv, c code) error {
			delete(e.opts.Clients, "sms-optional")
			e.rebuild(t)
			_, err := e.verify(t, c.Handle, c.code)
			return err
		}},
		"another kind's handle": {"step", func(t *testing.T, e *otpEnv, _ code) error {
			f := e.startPhone(t, e.newAccount(t, "third@example.org", false))
			_, err := e.verify(t, f.Handle, e.phoneCode(t, f))
			return err
		}},
		"account closed": {"account", func(t *testing.T, e *otpEnv, c code) error {
			e.exec(t, "UPDATE accounts SET status = 'deleted' WHERE id = ?", e.plainID)
			_, err := e.verify(t, c.Handle, c.code)
			return err
		}},
		"phone replaced": {"identifier", func(t *testing.T, e *otpEnv, c code) error {
			e.exec(t, "UPDATE identifiers SET retired_at = now() WHERE account_id = ? AND type = 'phone'", e.plainID)
			e.givePhone(t, e.plainID, newPhone)
			_, err := e.verify(t, c.Handle, c.code)
			return err
		}},
		"phone unverified": {"identifier", func(t *testing.T, e *otpEnv, c code) error {
			e.exec(t, "UPDATE identifiers SET verified_at = NULL WHERE account_id = ? AND type = 'phone'", e.plainID)
			_, err := e.verify(t, c.Handle, c.code)
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newOTPEnv(t)
			c := e.sent(t, ask("sms-optional", plainPhone))
			err := tt.try(t, e, c)
			wantCodeInvalid(t, name, err)
			if n := e.mfaEnv.sessions(t, e.plainID); n != 0 {
				t.Errorf("%d sessions", n)
			}
			// The audit tells the operator what the answer does not: why, and on which account and flow.
			a := e.last(t, otpVerified)
			if a["outcome"] != "failure" || a["code"] != "CODE_INVALID" || a["failed"] != tt.failed {
				t.Errorf("audit %v; want CODE_INVALID, failed %q", a, tt.failed)
			}
			onAccount := e.count(t, "SELECT count(*) FROM auth_audit WHERE action = ? AND details->>'failed' = ? AND account_id IS NOT NULL", otpVerified, tt.failed)
			if known := tt.failed != "handle"; (a["flow_id"] != nil) != known || (onAccount > 0) != known {
				t.Errorf("audit %v, %d rows with the account; want the flow and account: %t", a, onAccount, known)
			}
			if tt.failed != "handle" && tt.failed != "step" && a["flow_id"] != c.flowID.String() {
				t.Errorf("audit flow %v; want %v", a["flow_id"], c.flowID)
			}
			if n := e.failures(t, e.plainID); n != 0 {
				t.Errorf("%d factor failures; want none (L-11 does not count sign-in codes)", n)
			}
			e.leaksNothing(t, []error{err}, plainPhone, string(c.code), string(c.Handle))
		})
	}
}

// TestVerifyOTPUsed: a used code, and the handle of a completed sign-in, answer the same.
func TestVerifyOTPUsed(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	c := e.sent(t, ask("sms-optional", plainPhone))
	e.passes(t, c)
	_, err := e.verify(t, c.Handle, c.code)
	wantCodeInvalid(t, "a used code", err)
	if n := e.mfaEnv.sessions(t, e.plainID); n != 1 {
		t.Errorf("%d sessions; want 1", n)
	}
}

// TestVerifyOTPAttempts (I-4, I-5): each wrong try is stored although it answers an error, tries
// at once never exceed the limit, and the last one closes the challenge and erases its secret.
func TestVerifyOTPAttempts(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	c := e.sent(t, ask("sms-optional", plainPhone))
	attempts := func() int {
		return e.count(t, "SELECT attempts FROM challenges WHERE flow_id = ?", c.flowID)
	}
	_, err := e.verify(t, c.Handle, notCode(c.code))
	wantCodeInvalid(t, "wrong", err)
	if n := attempts(); n != 1 {
		t.Fatalf("%d attempts stored; want 1", n)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { _, _ = e.verify(t, c.Handle, notCode(c.code)) })
	}
	wg.Wait()
	if n := attempts(); n != 3 {
		t.Errorf("%d attempts; want 3", n)
	}
	if ch := e.challenge(t, c.flowID, flow.PurposeSignIn); !ch.Closed || ch.Consumed || ch.Secret != nil {
		t.Errorf("challenge %+v; want closed, not consumed, its secret erased", ch)
	}
}

// TestVerifyOTPNotInFactorFailures: ten wrong sign-in codes, which anyone can send, do not lock
// the owner's second factor (SDD D-17); an account at L-11 still passes its first step, and the
// second step still refuses it.
func TestVerifyOTPNotInFactorFailures(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	for range 4 {
		c := e.sent(t, ask("sms-optional", mfaPhone))
		for range 3 {
			_, err := e.verify(t, c.Handle, notCode(c.code))
			wantCodeInvalid(t, "wrong", err)
		}
		e.pastShortWindow(t)
		e.exec(t, "UPDATE challenges SET closed_at = closed_at - interval '20 minutes', created_at = created_at - interval '30 minutes'")
	}
	if n := e.failures(t, e.accountID); n != 0 {
		t.Fatalf("%d factor failures; want 0", n)
	}
	e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", e.accountID)
	res := e.passes(t, e.sent(t, ask("sms-optional", mfaPhone)))
	if res.Step == nil {
		t.Fatalf("result %v; want the second step", res)
	}
	_, err := e.second(t, res.Step.Handle, totpValue(e.totpNow()))
	checkDomainCode(t, "the second step at L-11", err, domain.CodeRateLimited)
}

// TestVerifyOTPSecondStep: each channel, with and without TOTP, on optional and required clients,
// to the session and its amr (I-16, T-30, TDD-03 §7).
func TestVerifyOTPSecondStep(t *testing.T) {
	t.Parallel()
	for _, ch := range []string{"sms", "email"} {
		request := func(client string, totp bool) app.RequestSignInOTP {
			value := map[string]string{"sms false": plainPhone, "sms true": mfaPhone, "email false": enrolEmail, "email true": mfaEmail}[ch+map[bool]string{true: " true", false: " false"}[totp]]
			if ch == "sms" {
				return ask(client, value)
			}
			return askEmail(client, value)
		}
		for _, mfaMode := range []string{"optional", "required"} {
			client := ch + "-" + mfaMode
			t.Run(client+" with TOTP", func(t *testing.T) {
				t.Parallel()
				e := newOTPEnv(t)
				c := e.sent(t, request(client, true))
				res := e.passes(t, c)
				if res.Tokens != nil || res.Step == nil || res.Step.Code != app.StepMFARequired || res.Step.FlowID != c.flowID {
					t.Fatalf("result %v; want MFA_REQUIRED on the flow", res)
				}
				if n := e.mfaEnv.sessions(t, e.accountID); n != 0 {
					t.Fatalf("%d sessions before the second factor (I-16)", n)
				}
				if a := e.last(t, otpVerified); a["outcome"] != "success" || a["step"] != "MFA_REQUIRED" || a["flow_id"] != c.flowID.String() {
					t.Errorf("audit %v", a)
				}
				signed, err := e.second(t, res.Step.Handle, totpValue(e.totpNow()))
				if err != nil {
					t.Fatal(err)
				}
				if got := e.session(t, signed.SessionID).AMR; !slices.Equal(got, []string{ch, "otp", "mfa"}) {
					t.Errorf("amr %v", got)
				}
			})
			t.Run(client+" with a recovery code", func(t *testing.T) {
				t.Parallel()
				e := newOTPEnv(t)
				res := e.passes(t, e.sent(t, request(client, true)))
				signed, err := e.second(t, res.Step.Handle, recoveryValue(mfaCodes[0]))
				if err != nil {
					t.Fatal(err)
				}
				if got := e.session(t, signed.SessionID).AMR; !slices.Equal(got, []string{ch, "rcode", "mfa"}) {
					t.Errorf("amr %v", got)
				}
			})
		}
		t.Run(ch+"-optional without TOTP", func(t *testing.T) {
			t.Parallel()
			e := newOTPEnv(t)
			c := e.sent(t, request(ch+"-optional", false))
			res := e.passes(t, c)
			if res.Tokens == nil || res.Step != nil {
				t.Fatalf("result %v; want tokens", res)
			}
			if s := e.session(t, res.Tokens.SessionID); !slices.Equal(s.AMR, []string{ch}) || s.UserAgent != "Code/1.0" {
				t.Errorf("session %+v", s)
			}
			if end := e.flowEnd(t, c.flowID); end != "completed" {
				t.Errorf("flow %s", end)
			}
		})
		t.Run(ch+"-required without TOTP", func(t *testing.T) {
			t.Parallel()
			e := newOTPEnv(t)
			res := e.passes(t, e.sent(t, request(ch+"-required", false)))
			if res.Tokens != nil || res.Step == nil || res.Step.Code != app.StepMFAEnrolmentRequired {
				t.Fatalf("result %v; want MFA_ENROLMENT_REQUIRED", res)
			}
			if n := e.mfaEnv.sessions(t, e.plainID); n != 0 {
				t.Fatalf("%d sessions before enrolment (I-16)", n)
			}
			setup := e.start(t, res.Step.Handle)
			got, err := e.confirm(t, res.Step.Handle, e.code(secretOf(t, setup), 0))
			if err != nil {
				t.Fatal(err)
			}
			if amr := e.session(t, got.SignedIn.SessionID).AMR; !slices.Equal(amr, []string{ch, "otp", "mfa"}) {
				t.Errorf("amr %v", amr)
			}
		})
	}
}

// TestVerifyOTPOnce: the same right code sent twice at once signs in once.
func TestVerifyOTPOnce(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	for i := range 5 {
		c := e.sent(t, ask("sms-optional", plainPhone))
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for j := range errs {
			wg.Go(func() { _, errs[j] = e.verify(t, c.Handle, c.code) })
		}
		wg.Wait()
		if (errs[0] == nil) == (errs[1] == nil) {
			t.Fatalf("answers %v; want one sign-in", errs)
		}
		if errs[0] == nil {
			errs[0] = errs[1]
		}
		wantCodeInvalid(t, "the second", errs[0])
		if n := e.mfaEnv.sessions(t, e.plainID); n != i+1 {
			t.Fatalf("%d sessions after %d codes", n, i+1)
		}
		e.exec(t, "DELETE FROM challenge_sends")
	}
}

// TestVerifyOTPOnceSecondStep: the same right code sent twice at once gives one handle for the
// second step, and that one works.
func TestVerifyOTPOnceSecondStep(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	for range 5 {
		c := e.sent(t, ask("sms-optional", mfaPhone))
		res, errs := make([]app.SignInResult, 2), make([]error, 2)
		var wg sync.WaitGroup
		for j := range errs {
			wg.Go(func() { res[j], errs[j] = e.verify(t, c.Handle, c.code) })
		}
		wg.Wait()
		if (errs[0] == nil) == (errs[1] == nil) {
			t.Fatalf("answers %v; want one second step", errs)
		}
		won := 0
		if errs[0] != nil {
			won = 1
		}
		wantCodeInvalid(t, "the second", errs[1-won])
		h := sha256.Sum256(res[won].Step.Handle)
		if f, err := e.flows.FindByHandle(t.Context(), h[:]); err != nil || f.ID != c.flowID {
			t.Fatalf("the winner's handle finds %v, %v; want %v", f.ID, err, c.flowID)
		}
		e.exec(t, "DELETE FROM challenge_sends")
	}
}

// TestVerifyOTPRereads: the status and roles are those at the second call, and a refusal of a
// right code leaves it usable.
func TestVerifyOTPRereads(t *testing.T) {
	t.Parallel()
	suspend := func(t *testing.T, e *otpEnv) {
		e.exec(t, "UPDATE accounts SET status = 'suspended', status_reason = 'x' WHERE id = ?", e.plainID)
	}
	t.Run("suspended", func(t *testing.T) {
		t.Parallel()
		e := newOTPEnv(t)
		c := e.sent(t, ask("sms-optional", plainPhone))
		suspend(t, e)
		if res := e.passes(t, c); res.Tokens == nil || res.Tokens.Status != account.StatusSuspended {
			t.Errorf("result %v; want a restricted session", res)
		}
	})
	for name, tt := range map[string]struct {
		change, undo func(t *testing.T, e *otpEnv)
		code         domain.Code
	}{
		"suspended without restricted sign-in": {func(t *testing.T, e *otpEnv) {
			suspend(t, e)
			e.opts.RestrictedSignIn = false
			e.rebuild(t)
		}, func(t *testing.T, e *otpEnv) {
			e.exec(t, "UPDATE accounts SET status = 'active', status_reason = NULL WHERE id = ?", e.plainID)
		}, domain.CodeAccountRestricted},
		"role removed": {func(t *testing.T, e *otpEnv) {
			e.exec(t, "UPDATE account_roles SET role = 'other' WHERE account_id = ?", e.plainID)
		}, func(t *testing.T, e *otpEnv) {
			e.exec(t, "UPDATE account_roles SET role = 'member' WHERE account_id = ?", e.plainID)
		}, domain.CodeRoleNotPermitted},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newOTPEnv(t)
			c := e.sent(t, ask("sms-optional", plainPhone))
			tt.change(t, e)
			before := tables(t, e.su)
			_, err := e.verify(t, c.Handle, notCode(c.code))
			wantCodeInvalid(t, "a wrong code tells nothing of the account", err)
			before["challenges"], before["accounts"] = tables(t, e.su)["challenges"], tables(t, e.su)["accounts"]
			_, err = e.verify(t, c.Handle, c.code)
			checkDomainCode(t, name, err, tt.code)
			if a := e.last(t, otpVerified); a["outcome"] != "failure" || a["code"] != string(tt.code) {
				t.Errorf("audit %v", a)
			}
			if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
				t.Errorf("the refusal wrote (-before +after):\n%s", diff)
			}
			tt.undo(t, e)
			e.passes(t, c)
		})
	}
}

// TestVerifyOTPSpentOnGoneIdentifier: a right code for a phone the account no longer has is used up.
func TestVerifyOTPSpentOnGoneIdentifier(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	c := e.sent(t, ask("sms-optional", plainPhone))
	e.exec(t, "UPDATE identifiers SET retired_at = now() WHERE account_id = ? AND type = 'phone'", e.plainID)
	_, err := e.verify(t, c.Handle, c.code)
	wantCodeInvalid(t, "a code to a retired phone", err)
	if ch := e.challenge(t, c.flowID, flow.PurposeSignIn); !ch.Closed || ch.Secret != nil {
		t.Errorf("challenge %+v; want it closed", ch)
	}
}

// TestOTPHandleSteps: a handle works at its own step alone, and is counted at no other.
func TestOTPHandleSteps(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	first := e.sent(t, ask("sms-optional", mfaPhone))
	plain := e.sent(t, ask("sms-required", plainPhone))
	unchanged := func(what string, call func() error, code domain.Code) {
		t.Helper()
		before := tables(t, e.su)
		checkDomainCode(t, what, call(), code)
		if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
			t.Errorf("%s wrote:\n%s", what, diff)
		}
	}
	unchanged("a first-step handle at the second factor", func() error {
		_, err := e.second(t, first.Handle, totpValue(e.totpNow()))
		return err
	}, domain.CodeChallengeClosed)
	unchanged("a first-step handle at the enrolment's start", func() error {
		_, err := e.enrol.Start(t.Context(), app.StartEnrolment{Handle: plain.Handle, IP: mfaIP})
		return err
	}, domain.CodeChallengeClosed)
	unchanged("a first-step handle at the enrolment's confirmation", func() error {
		_, err := e.enrol.Confirm(t.Context(), app.ConfirmEnrolment{Handle: plain.Handle, Code: flow.Secret("123456"), IP: mfaIP})
		return err
	}, domain.CodeChallengeClosed)

	for name, step := range map[string]*app.SignInStep{"second_factor": e.passes(t, first).Step, "enrolment": e.passes(t, plain).Step} {
		unchanged("a handle at "+name, func() error {
			_, err := e.verify(t, step.Handle, first.code)
			return err
		}, domain.CodeCodeInvalid)
	}
	// The used first-step handles open nothing after the move.
	unchanged("a used handle at the second factor", func() error {
		_, err := e.second(t, first.Handle, totpValue(e.totpNow()))
		return err
	}, domain.CodeChallengeClosed)
}

// TestOTPOthersDoNotEndSignIn: a stranger who asks for codes to an address, and guesses at them,
// ends neither its owner's code nor their second step.
func TestOTPOthersDoNotEndSignIn(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	second := e.passes(t, e.sent(t, ask("sms-optional", mfaPhone))).Step
	e.pastShortWindow(t)
	owner := e.sent(t, ask("sms-optional", mfaPhone))
	if _, err := e.signIn.RequestOTP(t.Context(), ask("sms-optional", mfaPhone)); err != nil { // refused by L-7
		t.Fatal(err)
	}
	e.pastShortWindow(t)
	stranger := e.sent(t, ask("sms-optional", mfaPhone))
	for range 4 {
		_, err := e.verify(t, stranger.Handle, notCode(stranger.code))
		wantCodeInvalid(t, "a stranger's guess", err)
	}
	if _, err := e.second(t, second.Handle, totpValue(e.totpNow())); err != nil {
		t.Errorf("the owner's second step: %v", err)
	}
	if res := e.passes(t, owner); res.Step == nil {
		t.Errorf("the owner's code: %v", res)
	}
}

// TestVerifyOTPDevice: the session is on the device of a valid cookie, kept through a second step;
// without one a browser gets a new cookie; a native client's is ignored. No throttle bucket is read
// or reset (L-3).
func TestVerifyOTPDevice(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	cookie, device := e.deps.Devices.Issue()
	e.exec(t, `INSERT INTO sign_in_throttles (account_id, bucket, failures, delay_until, updated_at)
		VALUES (?, ?, 50, now() + interval '1 hour', now()), (?, 'untrusted', 50, now() + interval '1 hour', now())`, e.plainID, string(account.DeviceBucket(device)), e.plainID)
	throttles := tables(t, e.su)["sign_in_throttles"]
	verify := func(client, cookie string) app.SignedIn {
		t.Helper()
		c := e.sent(t, ask(client, plainPhone))
		e.exec(t, "DELETE FROM challenge_sends")
		res, err := e.signIn.VerifyOTP(t.Context(), app.VerifySignInOTP{Handle: c.Handle, Code: c.code, DeviceCookie: cookie, IP: mfaIP})
		if err != nil || res.Tokens == nil {
			t.Fatalf("%s: %v, %v", client, res, err)
		}
		return *res.Tokens
	}
	s := verify("sms-optional", cookie)
	if d := e.session(t, s.SessionID).DeviceID; d == nil || *d != device || s.DeviceCookie != "" {
		t.Errorf("device %v, new cookie %t; want the cookie's device and none", d, s.DeviceCookie != "")
	}
	for _, bad := range []string{"", "forged"} {
		s = verify("sms-optional", bad)
		if d := e.session(t, s.SessionID).DeviceID; d == nil || *d == device || s.DeviceCookie == "" {
			t.Errorf("cookie %q: device %v, new cookie %t; want a new device and its cookie", bad, d, s.DeviceCookie != "")
		}
	}
	s = verify("sms-native", cookie)
	if d := e.session(t, s.SessionID).DeviceID; d != nil || s.DeviceCookie != "" {
		t.Errorf("native: device %v, new cookie %t; want neither", d, s.DeviceCookie != "")
	}
	if tables(t, e.su)["sign_in_throttles"] != throttles {
		t.Error("a sign-in by code touched the password throttle")
	}

	c := e.sent(t, ask("sms-optional", mfaPhone))
	res, err := e.signIn.VerifyOTP(t.Context(), app.VerifySignInOTP{Handle: c.Handle, Code: c.code, DeviceCookie: cookie, IP: mfaIP})
	if err != nil {
		t.Fatal(err)
	}
	s, err = e.second(t, res.Step.Handle, totpValue(e.totpNow()))
	if err != nil {
		t.Fatal(err)
	}
	if d := e.session(t, s.SessionID).DeviceID; d == nil || *d != device || s.DeviceCookie != "" {
		t.Errorf("after the second step: device %v, new cookie %t", d, s.DeviceCookie != "")
	}
}

// TestVerifyOTPLimit: L-12 counts first, for a real and a made-up handle alike, and is not audited.
func TestVerifyOTPLimit(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	c := e.sent(t, ask("sms-optional", plainPhone))
	e.exhaust(t, app.RuleVerifyIP)
	for _, h := range []flow.Secret{c.Handle, flow.Secret("made-up")} {
		_, err := e.verify(t, h, c.code)
		checkDomainCode(t, "past L-12", err, domain.CodeRateLimited)
	}
	if n := len(e.audits(t, otpVerified)); n != 0 {
		t.Errorf("%d audits of per-IP refusals", n)
	}
}

// TestVerifyOTPFailure: a failure while the sign-in completes rolls everything back and is no
// answer about the code, which stays usable.
func TestVerifyOTPFailure(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	c := e.sent(t, ask("sms-optional", plainPhone))
	e.exec(t, "ALTER TABLE sessions RENAME TO sessions_gone")
	_, err := e.verify(t, c.Handle, c.code)
	var de *domain.Error
	if err == nil || (errors.As(err, &de) && de.Code != domain.CodeUnavailable) {
		t.Fatalf("VerifyOTP = %v; want a failure", err)
	}
	e.exec(t, "ALTER TABLE sessions_gone RENAME TO sessions")
	e.passes(t, c)
}

// TestVerifyOTPStepAuditFailure: a second step whose audit cannot be written fails and rolls back,
// so no first factor passes unrecorded and the code stays usable.
func TestVerifyOTPStepAuditFailure(t *testing.T) {
	t.Parallel()
	for name, cmd := range map[string]app.RequestSignInOTP{"second factor": ask("sms-optional", mfaPhone), "enrolment": ask("sms-required", plainPhone)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newOTPEnv(t)
			c := e.sent(t, cmd)
			e.breakAudit(t, "success")
			before := tables(t, e.su)
			res, err := e.verify(t, c.Handle, c.code)
			var de *domain.Error
			if err == nil || (errors.As(err, &de) && de.Code != domain.CodeUnavailable) || res.Step != nil {
				t.Fatalf("VerifyOTP = %v, %v; want a failure", res, err)
			}
			if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
				t.Errorf("the failure wrote (-before +after):\n%s", diff)
			}
			e.exec(t, "ALTER TABLE auth_audit DROP CONSTRAINT broken")
			if res := e.passes(t, c); res.Step == nil {
				t.Errorf("result %v; want the second step", res)
			}
		})
	}
}

// TestVerifyOTPAccountGone: an account purged between the lookup and the lock gets the one answer.
func TestVerifyOTPAccountGone(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	c := e.sent(t, ask("sms-optional", plainPhone))
	e.deps.Accounts = goneAccounts{e.deps.Accounts}
	e.rebuild(t)
	_, err := e.verify(t, c.Handle, c.code)
	wantCodeInvalid(t, "a purged account", err)
	if a := e.last(t, otpVerified); a["failed"] != "account" {
		t.Errorf("audit %v; want failed account", a)
	}
}

// countingMAC counts the codes it computes.
type countingMAC struct {
	app.MAC
	n int
}

func (m *countingMAC) OTP(id uuid.UUID, code []byte) []byte {
	m.n++
	return m.MAC.OTP(id, code)
}

// TestVerifyOTPOneMAC: a verification computes one MAC whether or not the handle is known
// (TDD-02 §5.2).
func TestVerifyOTPOneMAC(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	c := e.sent(t, ask("sms-optional", plainPhone))
	mac := &countingMAC{MAC: e.deps.MAC}
	e.deps.MAC, e.deps.Challenges = mac, challengesMAC(t, e.mfaEnv, e.flows, challengeRules, mac)
	e.rebuild(t)
	for what, handle := range map[string]flow.Secret{"known": c.Handle, "unknown": flow.Secret("nobody's handle")} {
		mac.n = 0
		_, err := e.verify(t, handle, notCode(c.code))
		wantCodeInvalid(t, what, err)
		if mac.n != 1 {
			t.Errorf("%s handle: %d MACs; want 1", what, mac.n)
		}
	}
}

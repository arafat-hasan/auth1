package app_test

import (
	"errors"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

const removeAction = "mfa.remove"

func (e *myTOTPEnv) remove(t *testing.T, cur app.CurrentSession, p app.ReauthProof) error {
	t.Helper()
	return e.my.Remove(t.Context(), cur, p, app.RequestMeta{IP: mfaIP})
}

// on reports whether anything is left of the account's second factor: the factor or a recovery
// code, used or not.
func (e *myTOTPEnv) on(t *testing.T, id uuid.UUID) bool {
	t.Helper()
	return e.count(t, `SELECT (SELECT count(*) FROM totp_factors WHERE account_id = ?) +
		(SELECT count(*) FROM recovery_codes WHERE account_id = ?)`, id, id) > 0
}

// removals counts the account's account.mfa_removed events and removed notices.
func (e *myTOTPEnv) removals(t *testing.T, id uuid.UUID) (events, notices int) {
	t.Helper()
	for _, n := range e.notices(t, message.NoticeMFAChanged) {
		if n["change"] == "removed" {
			notices++
		}
	}
	return len(e.events(t, id, app.EventMFARemoved)), notices
}

// TestRemoveTOTP is the second half of T-37: the factor and the recovery codes are erased, the
// open replacement and the waiting sign-in cancelled, every session but the caller's revoked, with
// one notice, one event and one audit entry. Another account keeps its session, factor and codes.
func TestRemoveTOTP(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	other := e.open(t, e.accountID, "native", nil)
	strangerID := e.newAccount(t, "stranger@example.com", true)
	stranger := e.open(t, strangerID, "native", nil)
	r := e.startReplacement(t, cur)
	step := e.password(t, "web", "")
	version := e.version(t, e.accountID)
	if err := e.remove(t, cur, proof(mfaPassword, totpValue(e.totpNow()))); err != nil {
		t.Fatal(err)
	}
	if e.on(t, e.accountID) {
		t.Error("the factor or a recovery code is left")
	}
	f := e.count(t, "SELECT count(*) FROM totp_factors WHERE account_id = ?", strangerID)
	c := e.count(t, "SELECT count(*) FROM recovery_codes WHERE account_id = ?", strangerID)
	if f != 1 || c != len(mfaCodes) {
		t.Errorf("another account has %d factors and %d recovery codes left, want 1 and %d", f, c, len(mfaCodes))
	}
	for name, id := range map[string]uuid.UUID{"replacement": r.FlowID, "sign-in": step.FlowID} {
		if _, cancelled, reason, _ := e.flowState(t, id); !cancelled || reason != "mfa_removed" {
			t.Errorf("%s flow: cancelled %t (%s), want mfa_removed", name, cancelled, reason)
		}
	}
	if n := e.count(t, "SELECT count(*) FROM flows WHERE pending_secret IS NOT NULL"); n != 0 {
		t.Error("the replacement's secret is not erased (I-5)")
	}
	if !e.live(t, cur) || e.live(t, other) || !e.live(t, stranger) {
		t.Error("want every session of the account revoked but the caller's")
	}
	if n := e.count(t, "SELECT count(*) FROM sessions WHERE id = ? AND revoke_reason = 'mfa_removed'", other.SessionID); n != 1 {
		t.Error("the other session's revoke_reason is not mfa_removed")
	}
	if ev, n := e.removals(t, e.accountID); ev != 1 || n != 1 {
		t.Errorf("%d events and %d notices, want one each", ev, n)
	}
	if n := e.count(t, "SELECT count(*) FROM outbox WHERE destination = 'event' AND subject = ?", e.accountID); n != 1 {
		t.Errorf("%d events in all, want account.mfa_removed alone", n)
	}
	if v := e.version(t, e.accountID); v != version+1 {
		t.Errorf("version %d, want %d", v, version+1)
	}
	if a := e.audits(t, removeAction); len(a) != 1 || a[0]["outcome"] != "success" || a[0]["second_factor"] != "totp" ||
		a[0]["sessions_revoked"] != float64(1) {
		t.Errorf("audits %v, want one success with one session revoked", a)
	}
	e.noLeak(t, string(e.totpNow()), r.Setup.Secret)
}

// TestRemoveTOTPNextSignIn: after a removal a sign-in on an optional client is complete with the
// password alone, and on a required one it enrols again.
func TestRemoveTOTPNextSignIn(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	if err := e.remove(t, cur, proof(mfaPassword, totpValue(e.totpNow()))); err != nil {
		t.Fatal(err)
	}
	if step := e.password(t, "secure", ""); step.Code != app.StepMFAEnrolmentRequired {
		t.Errorf("required client: %s, want MFA_ENROLMENT_REQUIRED", step.Code)
	}
	res, err := e.signIn.Password(t.Context(), app.SignInPassword{ClientID: "web", Type: "email", Value: mfaEmail,
		Password: flow.Secret(mfaPassword), IP: mfaIP})
	if err != nil || res.Tokens == nil {
		t.Errorf("optional client: %v, %v; want tokens", res, err)
	}
}

// TestRemoveTOTPOff: with TOTP off, or only started, a removal succeeds whatever the password, and
// writes nothing at all; the started secret stays confirmable.
func TestRemoveTOTPOff(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.plainID)
	e.open(t, e.plainID, "native", nil)
	for _, state := range []string{"no TOTP", "unconfirmed TOTP"} {
		before := tables(t, e.su)
		for _, p := range []app.ReauthProof{proof(mfaPassword), proof("nope"), proof(mfaPassword, totpValue(e.wrongTOTP()))} {
			if err := e.remove(t, cur, p); err != nil {
				t.Errorf("%s: %v", state, err)
			}
		}
		if diff := cmp.Diff(before, tables(t, e.su)); diff != "" || len(e.audits(t, removeAction)) != 0 || e.hasher.runs() != 0 {
			t.Errorf("%s: a removal with nothing to remove hashed, audited or wrote (-before +after):\n%s", state, diff)
		}
		if state == "no TOTP" {
			_, raw := e.enable(t, cur)
			e.hasher.verify = 0
			defer func() {
				if _, err := e.confirmEnable(t, cur, e.code(raw, 0)); err != nil {
					t.Errorf("confirm the started secret: %v", err)
				}
			}()
		}
	}
}

// TestRemoveTOTPReauthentication: with TOTP on, a wrong password, and a wrong or missing second
// factor, are one refusal, counted, that erases nothing.
func TestRemoveTOTPReauthentication(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, bucket := e.browser(t, e.accountID)
	other := e.open(t, e.accountID, "native", nil)
	for name, p := range map[string]app.ReauthProof{
		"password": proof("nope", totpValue(e.totpNow())), "missing": proof(mfaPassword),
		"totp": proof(mfaPassword, totpValue(e.wrongTOTP())), "recovery code": proof(mfaPassword, recoveryValue("ZZZZZ-ZZZZZ")),
	} {
		checkDomainCode(t, name, e.remove(t, cur, p), domain.CodeReauthenticationRequired)
	}
	if b, f := e.bucketFailures(t, e.accountID, bucket), e.failures(t, e.accountID); b != 1 || f != 3 {
		t.Errorf("%d password and %d factor failures, want 1 and 3", b, f)
	}
	if ev, n := e.removals(t, e.accountID); ev+n != 0 || e.unused(t) != len(mfaCodes) || !e.live(t, other) ||
		!e.verifies(t, totpValue(e.totpNow())) {
		t.Error("a refused removal erased, revoked or told")
	}
	refusedOrigin(t, e.su, removeAction, func() error {
		return e.my.Remove(t.Context(), cur, proof(mfaPassword, totpValue(e.totpNow())), app.RequestMeta{IP: mfaIP, Origin: otherOrigin})
	})
}

// TestRemoveTOTPWithRecoveryCode: a recovery code is verified, then everything is erased, the code
// just used included. Both notices are sent: the code's use (TDD-03 §3.2) and the removal.
func TestRemoveTOTPWithRecoveryCode(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	if err := e.remove(t, cur, proof(mfaPassword, recoveryValue(mfaCodes[0]))); err != nil {
		t.Fatal(err)
	}
	if e.on(t, e.accountID) {
		t.Error("the factor or a recovery code is left")
	}
	if n := e.notices(t, message.NoticeRecoveryCodes); len(n) != 1 || n[0]["change"] != "used" {
		t.Errorf("recovery-code notices %v, want one (used)", n)
	}
	if ev, n := e.removals(t, e.accountID); ev != 1 || n != 1 {
		t.Errorf("%d events and %d notices, want one each", ev, n)
	}
	if a := e.last(t, removeAction); a["outcome"] != "success" || a["second_factor"] != "recovery_code" {
		t.Errorf("audit %v", a)
	}
	e.noLeak(t, mfaCodes[0])
}

// TestRemoveTOTPGoneMeanwhile: TOTP removed between the password and the lock is the idempotent
// success, though the request's code can no longer pass: nothing more is written or told.
func TestRemoveTOTPGoneMeanwhile(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	var before map[string]string
	e.hasher.onVerify = func() {
		e.hasher.onVerify = nil
		if err := e.remove(t, cur, proof(mfaPassword, totpValue(e.totpNow()))); err != nil {
			t.Error(err)
		}
		before = tables(t, e.su)
	}
	if err := e.remove(t, cur, proof(mfaPassword, totpValue(e.totpNow()))); err != nil {
		t.Fatalf("removed meanwhile: %v", err)
	}
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" || len(e.audits(t, removeAction)) != 1 {
		t.Errorf("the second removal wrote or was audited (-before +after):\n%s", diff)
	}
}

// TestRemoveTOTPConcurrent: of two removals at once one erases. From one session both succeed;
// from two, the other's session is revoked with the rest.
func TestRemoveTOTPConcurrent(t *testing.T) {
	t.Parallel()
	for _, same := range []bool{true, false} {
		e := newMyTOTPEnv(t)
		a, _ := e.browser(t, e.accountID)
		b := a
		if !same {
			b = e.open(t, e.accountID, "native", nil)
		}
		// Both verify the password before either takes the lock.
		var both sync.WaitGroup
		both.Add(2)
		e.hasher.onVerify = func() { both.Done(); both.Wait() }
		var (
			wg         sync.WaitGroup
			errA, errB error
		)
		p := proof(mfaPassword, totpValue(e.totpNow()))
		wg.Go(func() { errA = e.remove(t, a, p) })
		wg.Go(func() { errB = e.remove(t, b, p) })
		wg.Wait()
		if same && (errA != nil || errB != nil) {
			t.Errorf("one session: %v, %v; want both to succeed", errA, errB)
		}
		if !same {
			if (errA == nil) == (errB == nil) {
				t.Fatalf("two sessions: %v, %v; want one success", errA, errB)
			}
			checkDomainCode(t, "the revoked session", errors.Join(errA, errB), domain.CodeTokenInvalid)
		}
		if ev, n := e.removals(t, e.accountID); ev != 1 || n != 1 || e.on(t, e.accountID) || e.failures(t, e.accountID) != 0 {
			t.Errorf("same session %t: %d events, %d notices, factor left %t", same, ev, n, e.on(t, e.accountID))
		}
	}
}

// TestRemoveRacesReplacement: no factor returns after a removal. A replacement confirmed second is
// closed, also when the removal lands between its check and its lock; confirmed first, the
// removal's old code is wrong, and the new factor's removes it.
func TestRemoveRacesReplacement(t *testing.T) {
	t.Parallel()
	t.Run("removal first", func(t *testing.T) {
		t.Parallel()
		e := newMyTOTPEnv(t)
		cur, _ := e.browser(t, e.accountID)
		r := e.startReplacement(t, cur)
		d := e.mdeps
		d.UnitOfWork = hookUoW{UnitOfWork: d.UnitOfWork, before: func() {
			if err := e.remove(t, cur, proof(mfaPassword, totpValue(e.totpNow()))); err != nil {
				t.Error(err)
			}
		}}
		my, err := app.NewMyTOTP(d, e.mopts)
		if err != nil {
			t.Fatal(err)
		}
		err = my.ConfirmReplacement(t.Context(), cur, app.ConfirmReplacement{FlowID: r.FlowID, Handle: r.Handle,
			Code: e.code(r.raw, 0), Meta: app.RequestMeta{IP: mfaIP}})
		checkDomainCode(t, "confirm after the removal", err, domain.CodeChallengeClosed)
		if e.on(t, e.accountID) || e.failures(t, e.accountID) != 0 {
			t.Error("a factor returned, or a failure was counted")
		}
	})
	t.Run("replacement first", func(t *testing.T) {
		t.Parallel()
		e := newMyTOTPEnv(t)
		cur, _ := e.browser(t, e.accountID)
		r := e.startReplacement(t, cur)
		old := e.totpNow()
		e.hasher.onVerify = func() {
			e.hasher.onVerify = nil
			if err := e.confirmWith(t, cur, r, e.code(r.raw, 0)); err != nil {
				t.Error(err)
			}
		}
		checkDomainCode(t, "the old factor's code", e.remove(t, cur, proof(mfaPassword, totpValue(old))), domain.CodeReauthenticationRequired)
		if err := e.remove(t, cur, proof(mfaPassword, totpValue(e.code(r.raw, 1)))); err != nil || e.on(t, e.accountID) {
			t.Errorf("the new factor's code: %v, factor left %t", err, e.on(t, e.accountID))
		}
	})
}

// TestRemoveEndsWaitingSignIn: a sign-in waiting for the second factor when TOTP is removed signs
// nobody in and counts nothing, also when the removal lands between its check and its lock.
func TestRemoveEndsWaitingSignIn(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	first, second := e.password(t, "web", ""), e.password(t, "web", "")
	code := e.totpNow()
	d := e.deps
	d.UnitOfWork = hookUoW{UnitOfWork: e.uow, before: func() {
		if err := e.remove(t, cur, proof(mfaPassword, recoveryValue(mfaCodes[0]))); err != nil {
			t.Error(err)
		}
	}}
	racing, err := app.NewSignIn(d, e.opts)
	if err != nil {
		t.Fatal(err)
	}
	sessions := e.mfaEnv.sessions(t, e.accountID)
	_, err = racing.SecondFactor(t.Context(), app.SignInSecondFactor{Handle: first.Handle, Value: totpValue(code), IP: mfaIP})
	checkDomainCode(t, "removed before the lock", err, domain.CodeChallengeClosed)
	for name, v := range map[string]app.SecondFactorValue{"TOTP": totpValue(code), "recovery code": recoveryValue(mfaCodes[1])} {
		_, err = e.second(t, second.Handle, v)
		checkDomainCode(t, name+" after the removal", err, domain.CodeChallengeClosed)
	}
	if n := e.mfaEnv.sessions(t, e.accountID); n != sessions || e.failures(t, e.accountID) != 0 {
		t.Errorf("%d sessions, want %d; or a failure was counted", n, sessions)
	}
}

// TestRemoveTOTPRollsBack: when the notice, the event or the audit cannot be written nothing is
// erased; an account no notice can reach is removed, and the audit says that nobody was told.
func TestRemoveTOTPRollsBack(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	e.open(t, e.accountID, "native", nil)
	p := proof(mfaPassword, totpValue(e.totpNow()))
	for name, fault := range map[string][2]string{
		"notice": {"outbox", "destination <> 'delivery'"},
		"event":  {"outbox", "destination <> 'event'"},
		"audit":  {"auth_audit", "outcome <> 'success'"},
	} {
		e.exec(t, "ALTER TABLE "+fault[0]+" ADD CONSTRAINT broken CHECK ("+fault[1]+") NOT VALID")
		before := tables(t, e.su)
		if err := e.remove(t, cur, p); err == nil {
			t.Errorf("%s: removed", name)
		}
		if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
			t.Errorf("%s: a failed removal wrote (-before +after):\n%s", name, diff)
		}
		e.exec(t, "ALTER TABLE "+fault[0]+" DROP CONSTRAINT broken")
	}
	e.exec(t, "UPDATE identifiers SET verified_at = NULL WHERE account_id = ?", e.accountID)
	if err := e.remove(t, cur, p); err != nil {
		t.Fatal(err)
	}
	if a := e.last(t, removeAction); a["notice_skipped"] != string(app.NoticeNoRecipient) {
		t.Errorf("audit %v, want notice_skipped", a)
	}
}

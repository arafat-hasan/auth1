package app_test

// The SMS budget (L-13, TDD-07 §6) on every path that sends an SMS, on PostgreSQL.

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// leaveSMS leaves n messages of the hour's budget, and of the next one's in case the test passes the
// hour.
func (e *mfaEnv) leaveSMS(t *testing.T, n int) {
	t.Helper()
	e.exec(t, `INSERT INTO sms_budget (hour, sent)
		SELECT date_trunc('hour', now(), 'UTC') + h * interval '1 hour', ? FROM generate_series(0, 1) h
		ON CONFLICT (hour) DO UPDATE SET sent = excluded.sent`, smsLimit-n)
}

// smsNotices are the notices of a deployment with phones alone, so that they go by SMS.
func (e *mfaEnv) smsNotices(t *testing.T) *app.Notices {
	t.Helper()
	types, errs := message.NewTypes(nil)
	if errs != nil {
		t.Fatal(errs)
	}
	n, err := app.NewNotices(e.repo, postgres.NewOutbox(e.db, system.UUIDv7{}), app.NewMessages(types),
		identifierRegistry(t, "phone"), e.clock, e.sms, app.NoticeOptions{RetiredAddressWindow: window, NewSignIn: true})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// unchanged runs step, which the budget must refuse, and checks that it wrote nothing but its audit.
func (e *mfaEnv) unchanged(t *testing.T, action string, step func() error) {
	t.Helper()
	before := tables(t, e.su)
	wantSpent(t, step())
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a refused send changed the tables:\n%s", diff)
	}
	a := e.audits(t, action)
	if len(a) == 0 || a[len(a)-1]["outcome"] != "failure" || a[len(a)-1]["code"] != "UNAVAILABLE" {
		t.Errorf("%s audits %v; want the refusal last", action, a)
	}
}

// TestRequestOTPBudgetSpent (I-20): with the budget spent, a request for a code by SMS is refused
// before any lookup, the same way whoever the number belongs to; one by email is not.
func TestRequestOTPBudgetSpent(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	e.leaveSMS(t, 0)
	for _, value := range []string{plainPhone, unknownPhone, "not a number"} {
		e.unchanged(t, otpRequested, func() error {
			_, err := e.signIn.RequestOTP(t.Context(), ask("sms-optional", value))
			return err
		})
	}
	if n := e.count(t, "SELECT count(*) FROM auth_audit WHERE action = ? AND account_id IS NOT NULL", otpRequested); n != 0 {
		t.Errorf("%d refusals name an account; the check comes before the lookup", n)
	}
	e.sent(t, askEmail("email-optional", enrolEmail))
}

// TestRequestOTPBudgetSpentSince: the budget spent after the check answers as a sent code does, and
// opens nothing.
func TestRequestOTPBudgetSpentSince(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	e.leaveSMS(t, 0)
	e.sms.stale = true
	before := tables(t, e.su)
	s, err := e.signIn.RequestOTP(t.Context(), ask("sms-optional", plainPhone))
	if err != nil || len(s.Handle) != 43 {
		t.Fatalf("RequestOTP = %v, %v; want the usual answer", s, err)
	}
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a code not sent changed the tables:\n%s", diff)
	}
	if a := e.last(t, otpRequested); a["sent"] != false || a["skipped"] != "sms_budget" {
		t.Errorf("audit %v; want it skipped for the budget", a)
	}
}

// registerPhone starts a registration with email and the phone value, then leaves the send limits
// room.
func (e *identifierEnv) registerPhone(t *testing.T, email, value string) app.RegistrationStarted {
	t.Helper()
	s, err := e.reg.Start(t.Context(), registerWith(email, value))
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '2 hours'")
	e.exec(t, "UPDATE challenges SET last_sent_at = last_sent_at - interval '2 hours' WHERE last_sent_at IS NOT NULL")
	return s
}

func registerWith(email, phone string) app.StartRegistration {
	c := app.StartRegistration{ClientID: "web", Locale: "en-GB", Password: flow.Secret(regPassword), IP: mfaIP,
		Identifiers: map[string]string{"email": email}}
	if phone != "" {
		c.Identifiers["phone"] = phone
	}
	return c
}

// TestResumeBudget (I-20): with the budget spent, a resume by SMS is refused before any lookup; spent
// since, it answers as ever and leaves no code open; and it sends as many as are left.
func TestResumeBudget(t *testing.T) {
	t.Parallel()
	const action = "registration.resume_request"
	e := newIdentifierEnv(t)
	e.registerPhone(t, "one@example.net", newPhone)
	e.registerPhone(t, "two@example.net", newPhone)
	resume := func(typ, value string) error {
		return e.reg.RequestResume(t.Context(), app.RequestResume{ClientID: "web", IdentifierType: typ, Value: value, IP: mfaIP})
	}
	resumes := func() (sent, open int) {
		return e.count(t, "SELECT count(*) FROM challenges WHERE purpose = 'resume' AND sends > 0"),
			e.count(t, "SELECT count(*) FROM challenges WHERE purpose = 'resume' AND closed_at IS NULL")
	}
	e.leaveSMS(t, 0)
	for _, value := range []string{newPhone, unknownPhone, "not a number"} {
		e.unchanged(t, action, func() error { return resume("phone", value) })
	}
	e.sms.stale = true
	if err := resume("phone", newPhone); err != nil {
		t.Fatalf("spent since the check: %v; want the usual answer", err)
	}
	if sent, open := resumes(); sent != 0 || open != 0 {
		t.Errorf("spent since the check: %d codes sent, %d open; want none", sent, open)
	}
	if a := e.last(t, action); a["sent"] != false || a["skipped"] != "sms_budget" {
		t.Errorf("audit %v; want it skipped for the budget", a)
	}
	e.sms.stale = false
	e.leaveSMS(t, 1)
	if err := resume("phone", newPhone); err != nil {
		t.Fatal(err)
	}
	if sent, open := resumes(); sent != 1 || open != 1 {
		t.Errorf("one left for two registrations: %d codes sent, %d open; want one", sent, open)
	}
	if err := resume("email", "one@example.net"); err != nil {
		t.Errorf("by email with the budget spent: %v", err)
	}
}

// TestRegistrationBudget: no registration is made without its code by SMS, whether the budget was
// spent before the start or meanwhile; a resend is refused too; email alone is not.
func TestRegistrationBudget(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	s := e.registerPhone(t, "one@example.net", newPhone)
	e.leaveSMS(t, 0)
	hashed := e.hasher.runs()
	start := func() error {
		_, err := e.reg.Start(t.Context(), registerWith("two@example.net", oldPhone))
		return err
	}
	e.unchanged(t, "registration.start", start)
	if n := e.hasher.runs() - hashed; n != 0 {
		t.Errorf("a start over the budget hashed %d times; want none", n)
	}
	e.sms.stale = true
	e.unchanged(t, "registration.start", start)
	e.unchanged(t, "registration.resend", func() error {
		return e.reg.Resend(t.Context(), app.ResendRegistration{FlowID: s.FlowID, Handle: s.Handle, IdentifierType: "phone", IP: mfaIP})
	})
	if _, err := e.reg.Start(t.Context(), registerWith("three@example.net", "")); err != nil {
		t.Errorf("by email alone with the budget spent: %v", err)
	}
}

// TestAcceptBudget: an invitation is not accepted without its code by SMS, and stays usable.
func TestAcceptBudget(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, true)
	id := e.invite(t, "web", inviteEmail)
	cmd := acceptCmd(e.token(t, id))
	cmd.Identifiers = map[string]string{"phone": invitePhone}
	accept := func() error { _, err := e.inv.Accept(t.Context(), cmd); return err }
	e.leaveSMS(t, 0)
	e.unchanged(t, "invitation.accept", accept)
	e.leaveSMS(t, 1)
	if err := accept(); err != nil {
		t.Errorf("Accept with one left: %v", err)
	}
}

// TestResetStepUpBudget: a reset whose proof is a code by SMS is not started without it.
func TestResetStepUpBudget(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t, withStepUp)
	e.addPhone(t, e.newAccount(t, "plain@example.org", false), recoveryPhone, true)
	e.leaveSMS(t, 0)
	token := e.link(t, "plain@example.org") // by email, whatever the budget
	e.unchanged(t, "password_reset.start", func() error { _, err := e.start(t, token); return err })
	e.leaveSMS(t, 1)
	if _, err := e.start(t, token); err != nil {
		t.Errorf("Start with one left: %v", err)
	}
}

// TestPhoneChangeBudget: a phone change is not started, nor its code sent again, over the budget.
func TestPhoneChangeBudget(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	cur, _ := e.browser(t, e.plainID)
	e.leaveSMS(t, 0)
	e.unchanged(t, phoneStart, func() error {
		_, err := e.change.StartPhone(t.Context(), cur, app.StartChange{Proof: proof(mfaPassword), NewValue: newPhone, Meta: changeMeta})
		return err
	})
	e.leaveSMS(t, 1)
	f := e.startPhone(t, e.plainID)
	e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '2 minutes'")
	e.exec(t, "UPDATE challenges SET last_sent_at = last_sent_at - interval '2 minutes'")
	e.unchanged(t, phoneResend, func() error { return e.resendPhone(t, f) })
}

// TestNoticesOverBudget: what a notice by SMS is about goes on without it over the budget, and the
// audit entry says so.
func TestNoticesOverBudget(t *testing.T) {
	t.Parallel()
	const skipped = "sms budget spent"
	t.Run("phone change", func(t *testing.T) {
		t.Parallel()
		e := newIdentifierEnv(t, withTypes(t, "phone"))
		e.givePhone(t, e.plainID, oldPhone)
		f := e.startPhone(t, e.plainID)
		code := e.phoneCode(t, f)
		e.leaveSMS(t, 0)
		if err := e.verifyPhone(t, f, code); err != nil {
			t.Fatal(err)
		}
		if a := e.last(t, phoneVerify); a["outcome"] != "success" || a["notice_skipped"] != skipped || len(e.changedNotices(t)) != 0 {
			t.Errorf("audit %v, notices %v; want none, skipped", a, e.changedNotices(t))
		}
	})
	t.Run("a change by support", func(t *testing.T) {
		t.Parallel()
		e := newSupportEnv(t)
		e.leaveSMS(t, 0)
		s := e.mustBegin(t, "k", newEmail)
		if a := e.last(t, supportStart); a["notices"] != 1.0 || a["notice_skipped"] != skipped {
			t.Errorf("start audit %v; want one notice, by email, and the phone's skipped", a)
		}
		if _, err := e.reg.ConfirmLink(t.Context(), app.ConfirmLink{Token: e.secret(t, s.FlowID, flow.PurposeEmailChangeNew), IP: mfaIP}); err != nil {
			t.Fatal(err)
		}
		if a := e.last(t, "email_change.confirm"); a["notices"] != 1.0 || a["notice_skipped"] != skipped {
			t.Errorf("confirmation audit %v; want one notice and the phone's skipped", a)
		}
	})
	t.Run("sign-in with a recovery code", func(t *testing.T) {
		t.Parallel()
		e := newMFAEnv(t)
		e.useSMSNotices(t)
		e.leaveSMS(t, 0)
		if _, err := e.second(t, e.password(t, "web", "").Handle, recoveryValue(mfaCodes[0])); err != nil {
			t.Fatal(err)
		}
		a := e.audits(t, "sign_in")
		if n := len(a); n == 0 || a[n-1]["outcome"] != "success" || a[n-1]["notice_skipped"] != skipped || a[n-1]["recovery_code_notice_skipped"] != skipped {
			t.Errorf("audits %v; want both notices skipped", a)
		}
		e.leaveSMS(t, 2)
		if _, err := e.second(t, e.password(t, "web", "").Handle, recoveryValue(mfaCodes[1])); err != nil {
			t.Fatal(err)
		}
		if n := len(e.notices(t, message.NoticeNewSignIn)) + len(e.notices(t, message.NoticeRecoveryCodes)); n != 2 {
			t.Errorf("%d notices within the budget; want 2", n)
		}
	})
}

// useSMSNotices gives accountID a phone and has the sign-in and the second factor send their notices
// by SMS.
func (e *mfaEnv) useSMSNotices(t *testing.T) {
	t.Helper()
	if err := e.repo.AddIdentifier(t.Context(), e.accountID, account.NewIdentifier{ID: system.UUIDv7{}.New(), Type: "phone", Value: oldPhone, Verified: true}); err != nil {
		t.Fatal(err)
	}
	var err error
	e.sfDeps.Notices = e.smsNotices(t)
	if e.factors, err = app.NewSecondFactor(e.sfDeps, e.sfOpts); err != nil {
		t.Fatal(err)
	}
	e.deps.Notices, e.deps.Factors = e.sfDeps.Notices, e.factors
	if e.signIn, err = app.NewSignIn(e.deps, e.opts); err != nil {
		t.Fatal(err)
	}
}

// TestRecoveryCodeNoticeAfterSends: a phone change reauthenticated with a recovery code, in a
// deployment without email, sends its own code before the notice of the recovery code, whose SMS
// takes the budget: the lock of an address after the budget's could deadlock (G-5).
func TestRecoveryCodeNoticeAfterSends(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t, withTypes(t, "phone"), func(e *identifierEnv) {
		e.useSMSNotices(t)
		e.rdeps.Factors = e.factors
		var err error
		if e.reauth, err = app.NewReauthentication(e.rdeps, e.ropts); err != nil {
			t.Fatal(err)
		}
		e.ideps.Reauth, e.ideps.Factors = e.reauth, e.factors
	})
	start := func(code string) {
		t.Helper()
		cur, _ := e.browser(t, e.accountID)
		if _, err := e.change.StartPhone(t.Context(), cur, app.StartChange{Proof: proof(mfaPassword, recoveryValue(code)),
			NewValue: newPhone, Meta: changeMeta}); err != nil {
			t.Fatal(err)
		}
	}
	start(mfaCodes[0])
	if n := e.notices(t, message.NoticeRecoveryCodes); len(n) != 1 || n[0]["change"] != "used" {
		t.Errorf("recovery-code notices %v; want one", n)
	}
	e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '2 minutes'")
	e.leaveSMS(t, 1)
	start(mfaCodes[1])
	if a := e.last(t, phoneStart); a["outcome"] != "success" || a["recovery_code_notice_skipped"] != "sms budget spent" {
		t.Errorf("audit %v; want the notice skipped, after the code", a)
	}
}

// TestSMSBudgetFailure: a budget that cannot be read or taken from is a failure, not a refusal:
// nothing is audited as one.
func TestSMSBudgetFailure(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	for _, privileges := range []string{"INSERT, UPDATE", "SELECT"} { // Take fails, then Left does too
		e.exec(t, "REVOKE "+privileges+" ON sms_budget FROM auth1_app")
		_, err := e.signIn.RequestOTP(t.Context(), ask("sms-optional", plainPhone))
		var de *domain.Error
		if err == nil || errors.As(err, &de) || len(e.audits(t, otpRequested)) != 0 {
			t.Errorf("RequestOTP without %s = %v, audits %v; want a failure, unaudited", privileges, err, e.audits(t, otpRequested))
		}
	}
}

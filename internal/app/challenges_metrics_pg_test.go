package app_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
)

// These are auth1_challenges_total (TDD-08 §5.2): a message sent, a try at a code and a challenge
// expired each count once, when their transaction has committed.

// pastSends moves every send two hours back, so the send limits leave room for the next.
func (e *mfaEnv) pastSends(t *testing.T) {
	t.Helper()
	e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '2 hours'")
	e.exec(t, "UPDATE challenges SET last_sent_at = last_sent_at - interval '2 hours' WHERE last_sent_at IS NOT NULL")
}

func TestVerificationChallengesCounted(t *testing.T) {
	t.Parallel()
	e := newCompleteEnv(t)
	resend := func(r registration) error {
		return e.reg.Resend(t.Context(), app.ResendRegistration{FlowID: r.flowID, Handle: r.handle, IdentifierType: "email", IP: mfaIP})
	}
	r := e.start(t, "web", "ada.one@example.org")
	wantCounted(t, e.metrics, "start", "challenge", counts{"verify_identifier sent": 1})
	if err := resend(r); codeOf(err) != domain.CodeResendTooSoon {
		t.Fatalf("resend at once: %v", err)
	}
	wantCounted(t, e.metrics, "a refused send", "challenge", nil)

	wrong := func() {
		t.Helper()
		if _, err := e.reg.VerifyCode(t.Context(), app.VerifyRegistrationCode{FlowID: r.flowID, Handle: r.handle,
			IdentifierType: "email", Code: flow.Secret("nope"), IP: mfaIP}); err == nil {
			t.Fatal("a wrong code verified")
		}
	}
	wrong()
	wrong()
	wantCounted(t, e.metrics, "wrong codes", "challenge", counts{"verify_identifier wrong": 2})
	wrong()
	wantCounted(t, e.metrics, "the last try", "challenge", counts{"verify_identifier exhausted": 1})
	wrong()
	wantCounted(t, e.metrics, "a try at a closed challenge", "challenge", nil)

	e.verified(t, "web", "ada.two@example.org")
	wantCounted(t, e.metrics, "verified", "challenge", counts{"verify_identifier sent": 1, "verify_identifier verified": 1})

	r = e.start(t, "web", "ada.three@example.org")
	e.pastSends(t)
	e.metrics.Take()
	if err := resend(r); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "sent again", "challenge", counts{"verify_identifier sent": 1})
	e.pastSends(t)
	e.exec(t, "UPDATE challenges SET expires_at = ? WHERE flow_id = ?", e.clock.Now().Add(-time.Second), r.flowID)
	if err := resend(r); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "an expired one replaced", "challenge", counts{"verify_identifier expired": 1, "verify_identifier sent": 1})
}

func TestResumeChallengesCounted(t *testing.T) {
	t.Parallel()
	e := newResumeEnv(t)
	_, rs := e.resumed(t, 2)
	wantCounted(t, e.metrics, "two flows", "challenge", counts{"verify_identifier sent": 2, "resume sent": 2})
	right := e.code(t, rs[0].ID)
	other := e.code(t, rs[1].ID)
	bad := notCode(right)
	if string(bad) == string(other) {
		bad = notCode(bad)
	}
	if _, err := e.reg.VerifyResume(t.Context(), verifyCmd(bad)); err == nil {
		t.Fatal("a wrong code resumed")
	}
	wantCounted(t, e.metrics, "wrong: a try at each", "challenge", counts{"resume wrong": 2})
	e.age(t, 2*time.Hour)
	e.exec(t, "UPDATE challenges SET expires_at = now() - interval '1 minute' WHERE id = ?", rs[1].ID)
	if err := e.reg.RequestResume(t.Context(), resumeCmd()); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "one expired, both sent", "challenge", counts{"resume expired": 1, "resume sent": 2})
	if _, err := e.reg.VerifyResume(t.Context(), verifyCmd(right)); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "resumed", "challenge", counts{"resume verified": 1, "resume wrong": 1})
	for range 2 {
		if _, err := e.reg.VerifyResume(t.Context(), verifyCmd(bad)); err == nil {
			t.Fatal("a wrong code resumed")
		}
	}
	wantCounted(t, e.metrics, "the other's last tries", "challenge", counts{"resume wrong": 1, "resume exhausted": 1})
}

// TestResumeUnsentNotCounted: a challenge the send limits refused was not sent, and closing it at
// once is no expiry.
func TestResumeUnsentNotCounted(t *testing.T) {
	t.Parallel()
	e := newResumeEnv(t)
	e.register(t, resumeEmail)
	e.exec(t, "UPDATE challenge_sends SET sent_at = now()")
	e.metrics.Take()
	if err := e.reg.RequestResume(t.Context(), resumeCmd()); err != nil {
		t.Fatal(err)
	}
	if rs := e.resumes(t); len(rs) != 1 || rs[0].Open {
		t.Fatalf("resume challenges %+v; want one, closed", rs)
	}
	wantCounted(t, e.metrics, "unsent", "challenge", nil)
}

func TestInvitationChallengesCounted(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, true)
	id := e.invite(t, "web", inviteEmail)
	wantCounted(t, e.metrics, "invited", "challenge", counts{"invitation sent": 1})
	e.accept(t, id, invitePhone)
	wantCounted(t, e.metrics, "accepted", "challenge", counts{"invitation verified": 1, "verify_identifier sent": 1})
}

func TestSignInChallengesCounted(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	c := e.sent(t, ask("sms-optional", plainPhone))
	wantCounted(t, e.metrics, "requested", "challenge", counts{"sign_in sent": 1})
	if _, err := e.signIn.RequestOTP(t.Context(), ask("sms-optional", "+447400999999")); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "a request that sends nothing", "challenge", nil)
	if _, err := e.verify(t, c.Handle, notCode(c.code)); err == nil {
		t.Fatal("a wrong code signed in")
	}
	wantCounted(t, e.metrics, "wrong", "challenge", counts{"sign_in wrong": 1})

	// A refusal after the right code rolls back: the code stays usable, and only its use counts.
	e.opts.RestrictedSignIn = false
	e.rebuild(t)
	e.exec(t, "UPDATE accounts SET status = 'suspended', status_reason = 'admin_action' WHERE id = ?", e.plainID)
	if _, err := e.verify(t, c.Handle, c.code); codeOf(err) != domain.CodeAccountRestricted {
		t.Fatalf("a suspended account: %v", err)
	}
	wantCounted(t, e.metrics, "a right code refused", "challenge", nil)
	e.exec(t, "UPDATE accounts SET status = 'active', status_reason = NULL WHERE id = ?", e.plainID)
	if _, err := e.verify(t, c.Handle, c.code); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "signed in", "challenge", counts{"sign_in verified": 1})
}

func TestResetChallengesCounted(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t, withStepUp)
	id := e.newAccount(t, "reset@example.org", false)
	e.addPhone(t, id, "+447400123987", true)
	token, s := e.started(t, "reset@example.org")
	wantCounted(t, e.metrics, "started", "challenge", counts{"reset_link sent": 1, "reset_step_up sent": 1})
	code := e.stepUpCode(t)
	if err := e.complete(t, s.FlowID, token, "a new passphrase entirely", app.SecondFactorValue{}, notCode(code)); err == nil {
		t.Fatal("a wrong code reset the password")
	}
	wantCounted(t, e.metrics, "wrong", "challenge", counts{"reset_step_up wrong": 1})
	if err := e.complete(t, s.FlowID, token, "a new passphrase entirely", app.SecondFactorValue{}, code); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "reset", "challenge", counts{"reset_step_up verified": 1, "reset_link verified": 1})
}

func TestIdentifierChangeChallengesCounted(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	s := e.mustStartEmail(t, "ada.new@example.org")
	wantCounted(t, e.metrics, "email change", "challenge", counts{"email_change_old sent": 1, "email_change_new sent": 1})
	for _, p := range []flow.Purpose{flow.PurposeEmailChangeOld, flow.PurposeEmailChangeNew} {
		if _, err := e.link(t, e.secret(t, s.FlowID, p)); err != nil {
			t.Fatal(err)
		}
		wantCounted(t, e.metrics, string(p), "challenge", counts{string(p) + " verified": 1})
	}

	f := e.startPhone(t, e.plainID)
	wantCounted(t, e.metrics, "phone change", "challenge", counts{"phone_change sent": 1})
	if err := e.verifyPhone(t, f, notCode(e.phoneCode(t, f))); err == nil {
		t.Fatal("a wrong code changed the phone")
	}
	wantCounted(t, e.metrics, "wrong", "challenge", counts{"phone_change wrong": 1})
	e.pastSends(t)
	e.expireCode(t)
	if err := e.resendPhone(t, f); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "expired and replaced", "challenge", counts{"phone_change expired": 1, "phone_change sent": 1})
	if err := e.verifyPhone(t, f, e.phoneCode(t, f)); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "changed", "challenge", counts{"phone_change verified": 1})
}

// TestExpiredChallengesCounted: the job counts each challenge past its lifetime by its purpose,
// those that close with their flow or their account too, once.
func TestExpiredChallengesCounted(t *testing.T) {
	t.Parallel()
	e := newExpiryEnv(t)
	e.seed(t, flow.KindRegistration, 60) // closes with its account
	signIn := e.seed(t, flow.KindSignIn, 60)
	e.exec(t, "UPDATE accounts SET status = 'active' WHERE id = ?", signIn.account)
	e.exec(t, "UPDATE challenges SET purpose = 'sign_in' WHERE id = ?", signIn.challenge) // with its flow
	open := e.seed(t, flow.KindRegistration, 0)
	e.exec(t, "UPDATE challenges SET expires_at = now() - interval '1 second' WHERE id = ?", open.challenge) // alone
	e.seed(t, flow.KindRegistration, 0)                                                                      // stays

	job := e.expiry(t, 1)
	if err := job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "expiry", "challenge", counts{"verify_identifier expired": 2, "sign_in expired": 1})
	if err := job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "the next run", "challenge", nil)
	if n := e.count(t, "SELECT count(*) FROM challenges WHERE closed_at IS NULL"); n != 1 {
		t.Errorf("%d open challenges; want the live one", n)
	}
}

// TestExhaustedCodesCounted: the last wrong try at a code counts exhausted, for each purpose with one.
func TestExhaustedCodesCounted(t *testing.T) {
	t.Parallel()
	check := func(t *testing.T, m *fakes.Metrics, p flow.Purpose, try func() error) {
		t.Helper()
		m.Take()
		for _, result := range []string{"wrong", "wrong", "exhausted"} {
			if err := try(); err == nil {
				t.Fatal("a wrong code passed")
			}
			wantCounted(t, m, result, "challenge", counts{string(p) + " " + result: 1})
		}
	}
	t.Run("sign_in", func(t *testing.T) {
		t.Parallel()
		e := newOTPEnv(t)
		c := e.sent(t, ask("sms-optional", plainPhone))
		check(t, e.metrics, flow.PurposeSignIn, func() error { _, err := e.verify(t, c.Handle, notCode(c.code)); return err })
	})
	t.Run("reset_step_up", func(t *testing.T) {
		t.Parallel()
		e := newRecoveryEnv(t, withStepUp)
		e.addPhone(t, e.newAccount(t, "reset@example.org", false), "+447400123987", true)
		token, s := e.started(t, "reset@example.org")
		wrong := notCode(e.stepUpCode(t))
		check(t, e.metrics, flow.PurposeResetStepUp, func() error {
			return e.complete(t, s.FlowID, token, "a new passphrase entirely", app.SecondFactorValue{}, wrong)
		})
	})
	t.Run("phone_change", func(t *testing.T) {
		t.Parallel()
		e := newIdentifierEnv(t)
		f := e.startPhone(t, e.plainID)
		wrong := notCode(e.phoneCode(t, f))
		check(t, e.metrics, flow.PurposePhoneChange, func() error { return e.verifyPhone(t, f, wrong) })
	})
}

// TestExpiredChallengesCountedWithFlow: a challenge past its expiry that closes with its flow counts
// expired whatever closes the flow, after the commit; one still valid counts nothing.
func TestExpiredChallengesCountedWithFlow(t *testing.T) {
	t.Parallel()
	e := newExpiryEnv(t)
	expired := func(kind flow.Kind) seeded {
		t.Helper()
		s := e.seed(t, kind, 0)
		e.exec(t, "UPDATE challenges SET expires_at = now() - interval '1 second' WHERE id = ?", s.challenge)
		return s
	}
	// closing runs fn with the account and the flow of s locked.
	closing := func(s seeded, fn func(ctx context.Context, f flow.Flow) error) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			f, err := e.flows.Find(ctx, s.flow, crypto.SHA256([]byte(s.flow.String())))
			if err != nil {
				return err
			}
			if _, err := e.accounts.GetForUpdate(ctx, s.account); err != nil {
				return err
			}
			if f, err = e.flows.LockFlow(ctx, f); err != nil {
				return err
			}
			return fn(ctx, f)
		}
	}
	cancel := func(ctx context.Context, f flow.Flow) error { return e.flows.Cancel(ctx, f.ID, flow.CloseReplaced) }
	one := counts{"verify_identifier expired": 1}

	s := expired(flow.KindSignIn)
	undo := errors.New("undo")
	if err := e.uow.Do(t.Context(), func(ctx context.Context) error {
		if err := closing(s, cancel)(ctx); err != nil {
			return err
		}
		return undo
	}); !errors.Is(err, undo) {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "rolled back", "challenge", nil)
	e.do(t, closing(s, cancel))
	wantCounted(t, e.metrics, "Cancel", "challenge", one)
	e.do(t, closing(e.seed(t, flow.KindSignIn, 0), cancel))
	wantCounted(t, e.metrics, "Cancel of a valid one", "challenge", nil)

	e.do(t, closing(expired(flow.KindSignIn), func(ctx context.Context, f flow.Flow) error { return e.flows.Complete(ctx, f.ID) }))
	wantCounted(t, e.metrics, "Complete", "challenge", one)
	e.do(t, closing(expired(flow.KindSignIn), func(ctx context.Context, f flow.Flow) error {
		n, err := e.flows.CancelOpen(ctx, f.AccountID, f.Kind, flow.CloseReplaced)
		if n != 1 {
			t.Errorf("CancelOpen cancelled %d; want 1", n)
		}
		return err
	}))
	wantCounted(t, e.metrics, "CancelOpen", "challenge", one)
	e.do(t, closing(expired(flow.KindSignIn), func(ctx context.Context, f flow.Flow) error {
		_, closed, _, err := e.flows.FailAttempt(ctx, f, 1)
		if !closed {
			t.Error("FailAttempt closed nothing")
		}
		return err
	}))
	wantCounted(t, e.metrics, "FailAttempt", "challenge", one)
	e.do(t, closing(expired(flow.KindRegistration), func(ctx context.Context, f flow.Flow) error {
		id := uuid.New()
		return e.flows.Open(ctx, flow.NewFlow{ID: id, Kind: f.Kind, AccountID: f.AccountID, ClientID: f.ClientID,
			HandleHash: crypto.SHA256([]byte(id.String())), State: f.State, ExpiresAt: f.ExpiresAt})
	}))
	wantCounted(t, e.metrics, "Open", "challenge", one)

	s = e.seed(t, flow.KindSignIn, 60)
	e.exec(t, "UPDATE accounts SET status = 'active' WHERE id = ?", s.account)
	if n, err := e.flows.CloseExpired(t.Context(), 10); n != 1 || err != nil {
		t.Fatalf("CloseExpired = %d, %v; want 1", n, err)
	}
	wantCounted(t, e.metrics, "CloseExpired", "challenge", one)
}

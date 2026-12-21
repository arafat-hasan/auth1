package app_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/uptrace/bun"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// The per-client Origin check (TDD-04 §4.2) on the browser use cases that know the client from
// the body or from a flow: an Origin that is present but not one of the client's own is
// ORIGIN_NOT_ALLOWED, audited, and changes no table but the audit; the client's own Origin
// passes. A request without Origin (a native call) passing is what the other tests of each use
// case do.

// tables digests every table but the audit, so a refusal can be shown to write nothing else.
func tables(t *testing.T, su *bun.DB) map[string]string {
	t.Helper()
	ctx := t.Context()
	var names []string
	if err := su.NewRaw(`SELECT table_name FROM information_schema.tables
		WHERE table_schema = 'public' AND table_type = 'BASE TABLE' AND table_name NOT LIKE 'auth_audit%'
		ORDER BY table_name`).Scan(ctx, &names); err != nil {
		t.Fatal(err)
	}
	out := make(map[string]string, len(names))
	for _, n := range names {
		var d string
		if err := su.NewRaw("SELECT coalesce(md5(string_agg(t::text, ',' ORDER BY t::text)), '') FROM ? t",
			bun.Ident(n)).Scan(ctx, &d); err != nil {
			t.Fatal(err)
		}
		out[n] = d
	}
	return out
}

// originRefusals counts the audit rows of action refused with ORIGIN_NOT_ALLOWED.
func originRefusals(t *testing.T, su *bun.DB, action string) int {
	t.Helper()
	var n int
	if err := su.NewRaw(`SELECT count(*) FROM auth_audit WHERE action = ? AND outcome = 'failure'
		AND details->>'code' = 'ORIGIN_NOT_ALLOWED'`, action).Scan(t.Context(), &n); err != nil {
		t.Fatal(err)
	}
	return n
}

// refusedOrigin runs call, which must be refused with ORIGIN_NOT_ALLOWED, audited once as action,
// leaving every other table as it was.
func refusedOrigin(t *testing.T, su *bun.DB, action string, call func() error) {
	t.Helper()
	before, audited := tables(t, su), originRefusals(t, su, action)
	err := call()
	if !hasDomainCode(err, domain.CodeOriginNotAllowed) {
		t.Fatalf("%s: %v; want ORIGIN_NOT_ALLOWED", action, err)
	}
	if diff := cmp.Diff(before, tables(t, su)); diff != "" {
		t.Errorf("%s: a refused origin changed the tables (-before +after):\n%s", action, diff)
	}
	if n := originRefusals(t, su, action) - audited; n != 1 {
		t.Errorf("%s: %d refusals audited; want 1", action, n)
	}
}

// TestSignInOrigin: the password step checks the body's client; the second step the flow's.
func TestSignInOrigin(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	ctx := t.Context()
	cmd := app.SignInPassword{ClientID: "web", Type: "email", Value: mfaEmail, Password: flow.Secret(mfaPassword),
		Origin: otherOrigin, IP: mfaIP}
	refusedOrigin(t, e.su, "sign_in.password", func() error {
		_, err := e.signIn.Password(ctx, cmd)
		return err
	})
	cmd.Origin = webOrigin
	res, err := e.signIn.Password(ctx, cmd)
	if err != nil || res.Step == nil {
		t.Fatalf("web's own origin: %+v, %v", res, err)
	}

	second := app.SignInSecondFactor{Handle: res.Step.Handle, Value: totpValue(e.totpNow()), Origin: otherOrigin, IP: mfaIP}
	refusedOrigin(t, e.su, "sign_in.second_factor", func() error {
		_, err := e.signIn.SecondFactor(ctx, second)
		return err
	})
	second.Origin = webOrigin
	if _, err := e.signIn.SecondFactor(ctx, second); err != nil {
		t.Fatalf("second step with web's own origin: %v", err)
	}
}

// TestSignInOriginNative: a native client has no origins, so any Origin is refused.
func TestSignInOriginNative(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	refusedOrigin(t, e.su, "sign_in.password", func() error {
		_, err := e.signIn.Password(t.Context(), app.SignInPassword{ClientID: "native", Type: "email", Value: mfaEmail,
			Password: flow.Secret(mfaPassword), Origin: webOrigin, IP: mfaIP})
		return err
	})
}

// TestEnrolmentOrigin: both enrolment steps check the sign_in flow's client (secure).
func TestEnrolmentOrigin(t *testing.T) {
	t.Parallel()
	e := newEnrolEnv(t)
	ctx := t.Context()
	step := e.enrolStep(t)
	refusedOrigin(t, e.su, "sign_in.enrolment_start", func() error {
		_, err := e.enrol.Start(ctx, app.StartEnrolment{Handle: step.Handle, Origin: webOrigin, IP: mfaIP})
		return err
	})
	s, err := e.enrol.Start(ctx, app.StartEnrolment{Handle: step.Handle, Origin: otherOrigin, IP: mfaIP})
	if err != nil {
		t.Fatalf("start with secure's own origin: %v", err)
	}
	code := e.code(secretOf(t, s), 0)
	refusedOrigin(t, e.su, "mfa.enrol", func() error {
		_, err := e.enrol.Confirm(ctx, app.ConfirmEnrolment{Handle: step.Handle, Code: code, Origin: webOrigin, IP: mfaIP})
		return err
	})
	if _, err := e.enrol.Confirm(ctx, app.ConfirmEnrolment{Handle: step.Handle, Code: code, Origin: otherOrigin,
		IP: mfaIP}); err != nil {
		t.Fatalf("confirm with secure's own origin: %v", err)
	}
}

// TestCompleteRegistrationOrigin: completion checks the registration flow's client.
func TestCompleteRegistrationOrigin(t *testing.T) {
	t.Parallel()
	e := newCompleteEnv(t)
	r := e.verified(t, "web", "origin@example.org")
	cmd := app.CompleteRegistration{FlowID: r.flowID, Handle: r.handle, Origin: otherOrigin, IP: mfaIP}
	refusedOrigin(t, e.su, "registration.complete", func() error {
		_, err := e.reg.Complete(t.Context(), cmd)
		return err
	})
	cmd.Origin = webOrigin
	if _, err := e.reg.Complete(t.Context(), cmd); err != nil {
		t.Fatalf("web's own origin: %v", err)
	}
}

// TestResumeOrigin: a resume request checks the body's client. A resume code names no client, so
// a candidate whose flow's client does not admit the Origin is no candidate: the code is the same
// CODE_INVALID as any miss (I-20), and no try is counted on it.
func TestResumeOrigin(t *testing.T) {
	t.Parallel()
	e := newResumeEnv(t)
	ctx := t.Context()
	e.register(t, "resume-origin@example.org")
	req := app.RequestResume{ClientID: "web", IdentifierType: "email", Value: "resume-origin@example.org",
		Origin: otherOrigin, IP: resumeIP}
	refusedOrigin(t, e.su, "registration.resume_request", func() error { return e.reg.RequestResume(ctx, req) })
	req.Origin = webOrigin
	if err := e.reg.RequestResume(ctx, req); err != nil {
		t.Fatalf("web's own origin: %v", err)
	}
	rs := e.resumes(t)
	if len(rs) != 1 {
		t.Fatalf("%d resume challenges; want 1", len(rs))
	}
	verify := app.VerifyResume{IdentifierType: "email", Value: "resume-origin@example.org", Code: e.code(t, rs[0].ID),
		Origin: otherOrigin, IP: resumeIP}
	before := tables(t, e.su)
	_, err := e.reg.VerifyResume(ctx, verify)
	if !hasDomainCode(err, domain.CodeCodeInvalid) {
		t.Fatalf("verify from secure's origin: %v; want CODE_INVALID", err)
	}
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a code from another client's origin changed the tables (-before +after):\n%s", diff)
	}
	verify.Origin = webOrigin
	if _, err := e.reg.VerifyResume(ctx, verify); err != nil {
		t.Fatalf("verify with web's own origin: %v", err)
	}
}

// TestRecoveryOrigin: the request checks the body's client; start and complete the reset flow's.
func TestRecoveryOrigin(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	ctx := t.Context()
	refusedOrigin(t, e.su, "password_reset.request", func() error {
		return e.rec.Request(ctx, app.RequestReset{ClientID: "web", Value: mfaEmail, Origin: otherOrigin, IP: mfaIP})
	})
	if err := e.rec.Request(ctx, app.RequestReset{ClientID: "web", Value: "nobody@example.org", Origin: webOrigin,
		IP: mfaIP}); err != nil {
		t.Fatalf("web's own origin: %v", err)
	}

	token := e.link(t, mfaEmail)
	refusedOrigin(t, e.su, "password_reset.start", func() error {
		_, err := e.rec.Start(ctx, app.StartReset{Token: token, Origin: otherOrigin, IP: mfaIP})
		return err
	})
	s, err := e.rec.Start(ctx, app.StartReset{Token: token, Origin: webOrigin, IP: mfaIP})
	if err != nil {
		t.Fatalf("start with web's own origin: %v", err)
	}
	cmd := app.CompleteReset{FlowID: s.FlowID, Token: token, NewPassword: []byte("another long passphrase"),
		Factor: totpValue(e.totpNow()), Origin: otherOrigin, IP: mfaIP}
	refusedOrigin(t, e.su, "password_reset.complete", func() error { return e.rec.Complete(ctx, cmd) })
	cmd.Origin = webOrigin
	if err := e.rec.Complete(ctx, cmd); err != nil {
		t.Fatalf("complete with web's own origin: %v", err)
	}
}

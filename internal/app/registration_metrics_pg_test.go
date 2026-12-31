package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// brokenSuccessAudit writes no success entry, so the transaction that must write one rolls back.
type brokenSuccessAudit struct{ app.AuditWriter }

func (a brokenSuccessAudit) Write(ctx context.Context, e app.AuditEntry) error {
	if e.Outcome == app.OutcomeSuccess {
		return errors.New("no audit")
	}
	return a.AuditWriter.Write(ctx, e)
}

// TestRegistrationsCounted is auth1_registrations_total (TDD-08 §5.2) for registrations: started
// and completed once each, and nothing for a refusal or a rolled-back step.
func TestRegistrationsCounted(t *testing.T) {
	t.Parallel()
	e := newCompleteEnv(t)
	working := e.regDeps.Audit
	build := func(a app.AuditWriter) {
		t.Helper()
		e.regDeps.Audit = a
		var err error
		if e.reg, err = app.NewRegistration(e.regDeps, e.regOpts); err != nil {
			t.Fatal(err)
		}
	}

	build(brokenSuccessAudit{working})
	if _, err := e.reg.Start(t.Context(), app.StartRegistration{ClientID: "web", DisplayName: "Grace", Locale: "en-GB",
		Identifiers: map[string]string{"email": "first@example.org"}, Password: flow.Secret(mfaPassword), IP: mfaIP}); err == nil {
		t.Fatal("started without its audit")
	}
	wantCounted(t, e.metrics, "a start rolled back", "registration", nil)
	build(working)

	pending := e.start(t, "web", "pending@example.org")
	wantCounted(t, e.metrics, "start", "registration", counts{"web started": 1})
	if _, err := e.complete(t, pending); err == nil {
		t.Fatal("completed unverified")
	}
	wantCounted(t, e.metrics, "completion refused", "registration", nil)

	r := e.verified(t, "secure", "done@example.org")
	wantCounted(t, e.metrics, "start on another client", "registration", counts{"secure started": 1})
	build(brokenSuccessAudit{working})
	if _, err := e.complete(t, r); err == nil {
		t.Fatal("completed without its audit")
	}
	wantCounted(t, e.metrics, "a completion rolled back", "registration", nil)
	build(working)
	if _, err := e.complete(t, r); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "completion", "registration", counts{"secure completed": 1})
}

// TestInvitationsCounted: an invitation counts on its flow's client, once per invitation and not per
// request.
func TestInvitationsCounted(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	first := write("key", "same")
	for range 2 {
		if r, err := e.create(t, first, inviteCmd("web", inviteEmail)); err != nil || r.resp.Status >= 300 {
			t.Fatalf("invite: %+v, %v", r.resp, err)
		}
	}
	wantCounted(t, e.metrics, "an invitation and its replay", "registration", counts{"web started": 1})
	if _, err := e.create(t, write("other", "other"), inviteCmd("web", inviteEmail)); codeOf(err) != domain.CodeResendTooSoon {
		t.Fatalf("second invitation: %v; want its send refused", err)
	}
	wantCounted(t, e.metrics, "an invitation refused", "registration", nil)
}

// TestRegistrationsExpiredCounted: each pending account the job expires counts once, on its flow's
// client; other flows and later runs count nothing.
func TestRegistrationsExpiredCounted(t *testing.T) {
	t.Parallel()
	e := newExpiryEnv(t)
	e.seed(t, flow.KindRegistration, 60)
	invited := e.seed(t, flow.KindInvitation, 60)
	e.exec(t, "UPDATE accounts SET registered_via = 'invitation' WHERE id = ?", invited.account)
	e.seed(t, flow.KindRegistration, 0)
	job := e.expiry(t, 1)
	if err := job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "expiry", "registration", counts{"web expired": 2})
	if err := job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "the next run", "registration", nil)
}

// TestInvitationCompletedCounted: an accepted invitation completes on its flow's client.
func TestInvitationCompletedCounted(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	id := e.invite(t, "web", inviteEmail)
	got, err := e.inv.Accept(t.Context(), acceptCmd(e.token(t, id)))
	if err != nil {
		t.Fatal(err)
	}
	e.metrics.Take()
	if _, err := e.reg.Complete(t.Context(), app.CompleteRegistration{FlowID: got.FlowID, Handle: got.Handle, IP: mfaIP}); err != nil {
		t.Fatal(err)
	}
	wantCounted(t, e.metrics, "completed", "registration", counts{"web completed": 1})
}

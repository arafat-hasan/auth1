package app_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// testOrigins are the clients' own origins in the use-case tests: web and secure are browser
// clients, every other client (native among them) has none.
var testOrigins = app.ClientOrigins{
	"web":    {"https://web.example.com"},
	"secure": {"https://secure.example.com"},
}

// otherOrigin is secure's origin: the browser middleware admits it (it is some client's), but web
// does not. webOrigin is web's own.
const otherOrigin = "https://secure.example.com"

func TestClientOriginsCheck(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		client, origin string
		ok             bool
	}{
		{"web", "", true},
		{"web", webOrigin, true},
		{"web", otherOrigin, false},
		{"web", "https://web.example.com:443", false}, // exact, as browser.Guard compares
		{"web", "http://web.example.com", false},
		{"native", "", true},
		{"native", webOrigin, false},
		{"unknown", webOrigin, false},
	} {
		err := testOrigins.Check(c.client, c.origin)
		if c.ok && err != nil {
			t.Errorf("Check(%q, %q) = %v; want nil", c.client, c.origin, err)
		} else if !c.ok {
			wantCode(t, err, domain.CodeOriginNotAllowed)
		}
	}
	var none app.ClientOrigins
	if err := none.Check("web", ""); err != nil {
		t.Errorf("no origins, no Origin: %v", err)
	}
	wantCode(t, none.Check("web", webOrigin), domain.CodeOriginNotAllowed)
}

// state describes everything the registration steps write in the fakes, so a refusal can be
// shown to change nothing.
func (e *regEnv) state() string {
	s := fmt.Sprintf("accounts %d hashes %d events %d opened %d sends %v;", len(e.accounts.created),
		e.hasher.hashes, len(e.outbox.events), len(e.flows.opened), e.flows.sends)
	for _, id := range e.accounts.ids {
		s += fmt.Sprintf(" id %s verified %t;", id.Type, id.VerifiedAt != nil)
	}
	for _, ch := range e.flows.chs {
		s += fmt.Sprintf(" ch %s attempts %d closed %t consumed %t;", ch.ID, ch.Attempts, ch.ClosedAt != nil,
			ch.ConsumedAt != nil)
	}
	for id, f := range e.flows.byID {
		s += fmt.Sprintf(" flow %s %v;", id, f.State)
	}
	return s
}

// wantOriginRefused fails the test unless err is ORIGIN_NOT_ALLOWED, the fakes are as before, and
// the refusal is the last audit entry, with action and its code.
func (e *regEnv) wantOriginRefused(t *testing.T, before string, err error, action string) {
	t.Helper()
	wantCode(t, err, domain.CodeOriginNotAllowed)
	if after := e.state(); after != before {
		t.Errorf("a refused origin wrote:\nbefore %s\nafter  %s", before, after)
	}
	last := e.audit.entries[len(e.audit.entries)-1]
	if last.Action != action || last.Outcome != app.OutcomeFailure || last.Details["code"] != "ORIGIN_NOT_ALLOWED" {
		t.Errorf("last audit entry %+v; want %s refused with ORIGIN_NOT_ALLOWED", last, action)
	}
}

// TestRegistrationStartOrigin: an Origin that is not the body's client's own is refused before
// anything is hashed or written; web's own Origin, and none (a native call), pass.
func TestRegistrationStartOrigin(t *testing.T) {
	t.Parallel()
	e := newRegEnv(t)
	cmd := startCmd()
	cmd.Origin = otherOrigin
	before := e.state()
	_, err := e.reg.Start(context.Background(), cmd)
	e.wantOriginRefused(t, before, err, "registration.start")
	if e.audit.entries[len(e.audit.entries)-1].ClientID != "web" {
		t.Error("the refusal is not audited with its client")
	}

	cmd.Origin = webOrigin
	if _, err := e.reg.Start(context.Background(), cmd); err != nil {
		t.Fatalf("web's own origin: %v", err)
	}
	cmd.Origin = ""
	if _, err := e.reg.Start(context.Background(), cmd); err != nil {
		t.Fatalf("no origin: %v", err)
	}
}

// TestRegistrationStepsOrigin: the steps that find their flow by handle or link check the Origin
// against the flow's client, before any try is counted, any send made or anything verified.
func TestRegistrationStepsOrigin(t *testing.T) {
	t.Parallel()
	e := newRegEnv(t)
	s := e.started(t) // on web
	ctx := context.Background()
	token := e.opened(t, "email").Secret

	before := e.state()
	_, err := e.reg.VerifyCode(ctx, app.VerifyRegistrationCode{FlowID: s.FlowID, Handle: s.Handle,
		IdentifierType: "phone", Code: flow.Secret(rightCode), Origin: otherOrigin, IP: regIP})
	e.wantOriginRefused(t, before, err, "registration.verify")

	err = e.reg.Resend(ctx, app.ResendRegistration{FlowID: s.FlowID, Handle: s.Handle, IdentifierType: "phone",
		Origin: otherOrigin, IP: regIP})
	e.wantOriginRefused(t, before, err, "registration.resend")

	_, err = e.reg.ConfirmLink(ctx, app.ConfirmLink{Token: token, Origin: otherOrigin, IP: regIP})
	e.wantOriginRefused(t, before, err, "verification_link.confirm")

	_, err = e.reg.Complete(ctx, app.CompleteRegistration{FlowID: s.FlowID, Handle: s.Handle, Origin: otherOrigin, IP: regIP})
	e.wantOriginRefused(t, before, err, "registration.complete")

	// The flow's client's own Origin passes every step.
	if _, err := e.reg.VerifyCode(ctx, app.VerifyRegistrationCode{FlowID: s.FlowID, Handle: s.Handle,
		IdentifierType: "phone", Code: flow.Secret(wrongCode), Origin: webOrigin, IP: regIP}); err == nil {
		t.Fatal("a wrong code passed")
	} else {
		wantCode(t, err, domain.CodeCodeInvalid)
	}
	if _, err := e.reg.ConfirmLink(ctx, app.ConfirmLink{Token: token, Origin: webOrigin, IP: regIP}); err != nil {
		t.Fatalf("confirm with web's origin: %v", err)
	}
}

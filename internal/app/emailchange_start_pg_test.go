package app_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

const emailStart = "email_change.start"

// TestStartEmailRequired: a link goes to each address and nothing else; the flow lives as long as
// its links.
func TestStartEmailRequired(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	s := e.mustStartEmail(t, "  New@EXAMPLE.net ")
	oldCh, newCh := e.challenge(t, s.FlowID, flow.PurposeEmailChangeOld), e.challenge(t, s.FlowID, flow.PurposeEmailChangeNew)
	want := []string{
		"auth.email_change_confirm_new " + app.ChallengeTargetRef(newCh.ID),
		"auth.email_change_confirm_old " + app.IdentifierRef(e.identifierID(t, e.plainID, "email")),
	}
	if diff := cmp.Diff(want, e.messages(t)); diff != "" {
		t.Errorf("messages (-want +got):\n%s", diff)
	}
	if oldCh.Sends != 1 || newCh.Sends != 1 {
		t.Errorf("sends %d, %d; want 1 each", oldCh.Sends, newCh.Sends)
	}
	if want := e.clock.Now().Add(challengeRules.LinkTTL); !s.ExpiresAt.Equal(want) {
		t.Errorf("expires %v; want %v", s.ExpiresAt, want)
	}
	if len(s.Handle) != 0 {
		t.Error("an email change returned a handle")
	}
	a := e.last(t, emailStart)
	if a["outcome"] != "success" || a["flow_id"] != s.FlowID.String() || a["confirm_old"] != "required" {
		t.Errorf("audit %v", a)
	}
	if got := e.value(t, e.plainID, "email"); got != enrolEmail {
		t.Errorf("email changed to %q at the start", got)
	}
	e.leaksNothing(t, nil, enrolEmail, newEmail)
}

// TestStartEmailNotify: the new address gets the link, the old one a notice.
func TestStartEmailNotify(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t, withNotify)
	s := e.mustStartEmail(t, newEmail)
	want := []string{
		"auth.email_change_confirm_new " + app.ChallengeTargetRef(e.challenge(t, s.FlowID, flow.PurposeEmailChangeNew).ID),
		"auth.notice_email_change_requested " + app.IdentifierRef(e.identifierID(t, e.plainID, "email")),
	}
	if diff := cmp.Diff(want, e.messages(t)); diff != "" {
		t.Errorf("messages (-want +got):\n%s", diff)
	}
}

// TestStartEmailWithoutCurrent: an account with no email adds one, confirmed by the new address
// alone under either policy (SDD D-11).
func TestStartEmailWithoutCurrent(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	e.exec(t, "UPDATE identifiers SET retired_at = now() WHERE account_id = ?", e.plainID)
	s := e.mustStartEmail(t, newEmail)
	want := []string{"auth.email_change_confirm_new " + app.ChallengeTargetRef(e.challenge(t, s.FlowID, flow.PurposeEmailChangeNew).ID)}
	if diff := cmp.Diff(want, e.messages(t)); diff != "" {
		t.Errorf("messages (-want +got):\n%s", diff)
	}
	if a := e.last(t, emailStart); a["confirm_old"] != "notify" {
		t.Errorf("audit %v; want confirm_old notify", a)
	}
}

// TestStartEmailRefused: a value taken, the account's own, or not an email; what depends on the
// database is told only once the password and the second factor passed.
func TestStartEmailRefused(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	cur, _ := e.browser(t, e.accountID)
	totp := totpValue(e.totpNow())
	start := func(value string, p app.ReauthProof) error {
		_, err := e.change.StartEmail(t.Context(), cur, app.StartChange{Proof: p, NewValue: value, Meta: changeMeta})
		return err
	}
	var errs []error
	check := func(name string, err error, code domain.Code) {
		t.Helper()
		errs = append(errs, err)
		if codeOf(err) != code {
			t.Errorf("%s: %v; want %s", name, err, code)
		}
	}
	for _, value := range []string{enrolEmail, mfaEmail} { // taken, own
		check("wrong password", start(value, proof("wrong password", totp)), domain.CodeReauthenticationRequired)
		check("no second factor", start(value, proof(mfaPassword)), domain.CodeReauthenticationRequired)
	}
	before := tables(t, e.su)
	check("taken", start(enrolEmail, proof(mfaPassword, totp)), domain.CodeIdentifierTaken)
	err := start(strings.ToUpper(mfaEmail), proof(mfaPassword, totp))
	check("own value", err, domain.CodeValidationFailed)
	if f := fieldsOf(err); !cmp.Equal(f, []domain.FieldError{{Field: "new_email", Code: domain.FieldNotAllowed}}) {
		t.Errorf("own value fields %v", f)
	}
	check("not an email", start("nobody", proof(mfaPassword, totp)), domain.CodeIdentifierNotAllowed)
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a refusal changed the tables:\n%s", diff)
	}
	if err := start(newEmail, proof(mfaPassword, totp)); err != nil {
		t.Errorf("the code of a refused start is not usable: %v", err)
	}
	e.leaksNothing(t, errs, enrolEmail, mfaEmail, "nobody", newEmail)
}

// TestStartEmailAllOrNothing: a send refused for either address leaves the previous change, its
// links and every counter as they were.
func TestStartEmailAllOrNothing(t *testing.T) {
	t.Parallel()
	for _, full := range []string{enrolEmail, newEmail} {
		t.Run(full, func(t *testing.T) {
			t.Parallel()
			e := newIdentifierEnv(t)
			first := e.mustStartEmail(t, "first@example.net")
			e.exec(t, "UPDATE challenge_sends SET sent_at = now() - interval '5 minutes'")
			bidx, err := e.bidx.Compute("email", []byte(full))
			if err != nil {
				t.Fatal(err)
			}
			e.exec(t, `INSERT INTO challenge_sends (challenge_id, send, target_bidx, sent_at)
				SELECT c.id, n + 1, ?, now() - n * interval '2 minutes'
				FROM (SELECT id FROM challenges LIMIT 1) c, generate_series(1, 5) n`, bidx)
			cur, _ := e.browser(t, e.plainID)
			before := tables(t, e.su)
			_, err = e.change.StartEmail(t.Context(), cur, app.StartChange{Proof: proof(mfaPassword), NewValue: newEmail, Meta: changeMeta})
			wantCode(t, err, domain.CodeRateLimited)
			if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
				t.Errorf("a refused send changed the tables:\n%s", diff)
			}
			if got := e.flowEnd(t, first.FlowID); got != "open" {
				t.Errorf("the previous change is %s; want open", got)
			}
		})
	}
}

// TestStartEmailReplaces: a second start ends the first change.
func TestStartEmailReplaces(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t, withNotify)
	first := e.mustStartEmail(t, "first@example.net")
	second := e.mustStartEmail(t, newEmail)
	if a, b := e.flowEnd(t, first.FlowID), e.flowEnd(t, second.FlowID); a != "replaced" || b != "open" {
		t.Errorf("flows %s, %s; want replaced, open", a, b)
	}
	if ch := e.challenge(t, first.FlowID, flow.PurposeEmailChangeNew); !ch.Closed || ch.Secret != nil {
		t.Error("the replaced change's link is not closed and erased (I-5)")
	}
}

// TestStartEmailLimits: L-8 counts each message, before the password, so that a refusal does not
// tell it was right.
func TestStartEmailLimits(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		opts []identifierOption
		want int
	}{{"required", nil, 2}, {"notify", []identifierOption{withNotify}, 1}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newIdentifierEnv(t, c.opts...)
			before := e.limiter.Hits(app.RuleSendIP, app.IPKey(mfaIP))
			e.mustStartEmail(t, newEmail)
			if n := e.limiter.Hits(app.RuleSendIP, app.IPKey(mfaIP)) - before; n != c.want {
				t.Errorf("L-8 counted %d; want %d", n, c.want)
			}
			e.exhaust(t, app.RuleSendIP)
			cur, b := e.browser(t, e.plainID)
			_, err := e.change.StartEmail(t.Context(), cur, app.StartChange{Proof: proof("wrong password"), NewValue: "x@example.net", Meta: changeMeta})
			wantCode(t, err, domain.CodeRateLimited)
			if n := e.bucketFailures(t, e.plainID, b); n != 0 {
				t.Errorf("the password was checked past L-8: %d failures", n)
			}
		})
	}
}

// TestStartEmailNoLinkClient: a client without link_base_url could send no link (P-6).
func TestStartEmailNoLinkClient(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	cur := e.open(t, e.plainID, "native", nil)
	before := tables(t, e.su)
	_, err := e.change.StartEmail(t.Context(), cur, app.StartChange{Proof: proof(mfaPassword), NewValue: newEmail, Meta: changeMeta})
	wantCode(t, err, domain.CodeValidationFailed)
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("the refusal changed the tables:\n%s", diff)
	}
}

func TestStartEmailOrigin(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	cur, _ := e.browser(t, e.plainID)
	start := func(origin string) error {
		_, err := e.change.StartEmail(t.Context(), cur, app.StartChange{Proof: proof(mfaPassword), NewValue: newEmail,
			Meta: app.RequestMeta{IP: mfaIP, Origin: origin}})
		return err
	}
	refusedOrigin(t, e.su, emailStart, func() error { return start(otherOrigin) })
	if err := start(webOrigin); err != nil {
		t.Errorf("web's own origin: %v", err)
	}
}

func TestNewIdentifierChangeRefuses(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	if _, err := app.NewIdentifierChange(app.IdentifierChangeDeps{}, e.iopts); err == nil || !strings.Contains(err.Error(), "Savepoints") {
		t.Errorf("no dependencies: %v", err)
	}
	for name, change := range map[string]func(o *app.IdentifierChangeOptions){
		"phone lifetime": func(o *app.IdentifierChangeOptions) { o.PhoneFlowTTL = 0 },
		"no policy":      func(o *app.IdentifierChangeOptions) { o.ConfirmOld = "" },
		"support policy": func(o *app.IdentifierChangeOptions) { o.ConfirmOld = flow.ConfirmOldSupport },
	} {
		o := e.iopts
		change(&o)
		if _, err := app.NewIdentifierChange(e.ideps, o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestIdentifierChangePrints: no address, handle, code or password prints.
func TestIdentifierChangePrints(t *testing.T) {
	t.Parallel()
	const secret = "hunter2"
	id := uuid.New()
	for _, v := range []any{
		app.StartChange{NewValue: secret, Proof: proof(secret)},
		app.ChangeStarted{FlowID: id, Handle: flow.Secret(secret), ExpiresAt: time.Now()},
		app.PhoneCode{FlowID: id, Handle: flow.Secret(secret), Code: flow.Secret(secret)},
		app.PhoneResend{FlowID: id, Handle: flow.Secret(secret)},
	} {
		if s := fmt.Sprintf("%v %+v %#v %s", v, v, v, v); strings.Contains(s, secret) || strings.Contains(s, "104 117") {
			t.Errorf("%T prints its secret: %s", v, s)
		}
	}
}

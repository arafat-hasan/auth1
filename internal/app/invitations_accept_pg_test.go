package app_test

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// acceptCmd accepts by the link token with the test password.
func acceptCmd(token flow.Secret) app.AcceptInvitation {
	return app.AcceptInvitation{Token: token, Password: flow.Secret(mfaPassword), IP: mfaIP}
}

// verifiedEmail reports whether the account's current email is verified.
func (e *inviteEnv) verifiedEmail(t *testing.T, id uuid.UUID) bool {
	t.Helper()
	return e.count(t, `SELECT count(*) FROM identifiers WHERE account_id = ? AND type = 'email'
		AND verified_at IS NOT NULL AND retired_at IS NULL`, id) == 1
}

// TestAccept: accepting under an email-only policy verifies the email, stores the password and
// the locale, gives a new handle and leaves nothing to verify; the flow still ends when the
// invitation would have (P-11).
func TestAccept(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	id := e.invite(t, "web", inviteEmail)
	before := e.flowOf(t, id)
	token := e.token(t, id)
	cmd := acceptCmd(token)
	cmd.Locale = "de"
	got, err := e.inv.Accept(t.Context(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	if got.FlowID != before.ID || len(got.PendingTypes) != 0 || !near(got.ExpiresAt.Sub(e.clock.Now()), inviteTTL) {
		t.Errorf("accepted = flow %s, pending %v, expires %v", got.FlowID, got.PendingTypes, got.ExpiresAt)
	}
	h := hashOf(string(got.Handle))
	if _, err := e.flows.Find(t.Context(), got.FlowID, h); err != nil {
		t.Errorf("the new handle finds no flow: %v", err)
	}
	if diff := cmp.Diff(flow.InvitationState{Roles: []string{"member"}, Accepted: true, PendingTypes: []string{}}, e.flowOf(t, id).State); diff != "" {
		t.Errorf("state (-want +got):\n%s", diff)
	}
	a, err := e.repo.Get(t.Context(), id)
	if err != nil || a.Locale != "de" || a.Status != account.StatusPending {
		t.Errorf("account %s in %q, %v; want pending in de", a.Status, a.Locale, err)
	}
	if p, err := e.repo.PasswordCredential(t.Context(), id); err != nil || p.Hash != "phc:"+mfaPassword {
		t.Errorf("password = %v, %v", p, err)
	}
	if ch := e.challenge(t, id, "invitation", "email"); !ch.Consumed || ch.Secret != nil || !e.verifiedEmail(t, id) {
		t.Errorf("challenge %+v; want it consumed, its secret erased and the email verified", ch)
	}
	if n := len(e.events(t, id, "account.identifier_verified")); n != 1 {
		t.Errorf("%d identifier_verified events; want 1", n)
	}
	if a := e.audits(t, "invitation.accept"); len(a) != 1 || a[0]["outcome"] != "success" || a[0]["flow_id"] != got.FlowID.String() {
		t.Errorf("audit = %v; want one success", a)
	}
	e.checkNoPersonal(t, string(token), string(got.Handle), mfaPassword)
}

// TestAcceptWithPhone: the other required identifiers are stored unverified, each with a
// verification of its own, sent in the locale given, not the inviter's.
func TestAcceptWithPhone(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, true)
	id := e.invite(t, "web", inviteEmail)
	cmd := acceptCmd(e.token(t, id))
	cmd.Identifiers, cmd.Locale = map[string]string{"phone": "+44 7400 123456"}, "de"
	got, err := e.inv.Accept(t.Context(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{"phone"}, got.PendingTypes); diff != "" {
		t.Errorf("pending (-want +got):\n%s", diff)
	}
	ch := e.challenge(t, id, "verify_identifier", "phone")
	if !ch.Open || ch.Sends != 1 || !near(ch.TTL, challengeRules.OTPTTL) {
		t.Errorf("phone challenge %+v; want it open, sent, for the OTP's lifetime", ch)
	}
	var locale string
	if err := e.su.QueryRowContext(t.Context(), `SELECT body->>'locale' FROM outbox
		WHERE destination = 'delivery' AND body->>'request_id' = ?`, ch.ID.String()+":1").Scan(&locale); err != nil || locale != "de" {
		t.Errorf("the code goes in %q, %v; want de", locale, err)
	}
	e.checkNoPersonal(t, string(ch.Secret))
}

// TestAcceptUnsentVerification: a verification the send limits refuse stays open, unsent, for a
// resend, and the audit names it, as at registration. The resend sends it, and the person completes.
func TestAcceptUnsentVerification(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, true)
	first, second := e.invite(t, "web", inviteEmail), e.invite(t, "web", "second@example.org")
	var unsent registration
	for i, id := range []uuid.UUID{first, second} {
		cmd := acceptCmd(e.token(t, id))
		cmd.Identifiers = map[string]string{"phone": invitePhone}
		s, err := e.inv.Accept(t.Context(), cmd)
		if err != nil {
			t.Fatal(err)
		}
		unsent = registration{flowID: s.FlowID, handle: s.Handle, accountID: id}
		if ch := e.challenge(t, id, "verify_identifier", "phone"); !ch.Open || ch.Sends != 1-i {
			t.Errorf("invitation %d: challenge %+v; want it open with %d sends", i, ch, 1-i)
		}
	}
	a := e.audits(t, "invitation.accept")
	if len(a) != 2 || fmt.Sprint(a[1]["unsent_types"]) != "[phone]" || a[0]["unsent_types"] != nil {
		t.Errorf("audits = %v; want the second to name the unsent phone", a)
	}
	e.age(t)
	if err := e.reg.Resend(t.Context(), app.ResendRegistration{FlowID: unsent.flowID, Handle: unsent.handle,
		IdentifierType: "phone", IP: mfaIP}); err != nil {
		t.Fatalf("Resend = %v", err)
	}
	ch := e.challenge(t, second, "verify_identifier", "phone")
	if !ch.Open || ch.Sends != 1 {
		t.Errorf("after the resend: challenge %+v; want it open and sent once", ch)
	}
	if _, err := e.reg.VerifyCode(t.Context(), app.VerifyRegistrationCode{FlowID: unsent.flowID, Handle: unsent.handle,
		IdentifierType: "phone", Code: ch.Secret, IP: mfaIP}); err != nil {
		t.Fatal(err)
	}
	if got, err := e.complete(t, unsent); err != nil || got.Tokens == nil {
		t.Errorf("complete = %v; want tokens", err)
	}
}

// TestAcceptAfterResume: a resume verifies the invited email before the invitation is accepted;
// both the link and the resume's own handle still accept it, and the email is not verified, or
// announced, twice (P-7).
func TestAcceptAfterResume(t *testing.T) {
	t.Parallel()
	for name, by := range map[string]func(e *inviteEnv, id uuid.UUID, c app.LinkConfirmed) app.AcceptInvitation{
		"link": func(e *inviteEnv, id uuid.UUID, _ app.LinkConfirmed) app.AcceptInvitation {
			return acceptCmd(e.token(t, id))
		},
		"handle": func(_ *inviteEnv, _ uuid.UUID, c app.LinkConfirmed) app.AcceptInvitation {
			return app.AcceptInvitation{FlowID: c.FlowID, Handle: c.Handle, Password: flow.Secret(mfaPassword), IP: mfaIP}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newInviteEnv(t, false)
			id := e.invite(t, "web", inviteEmail)
			c := e.resume(t, id, inviteEmail)
			if !e.verifiedEmail(t, id) {
				t.Fatal("the resume did not verify the email")
			}
			got, err := e.inv.Accept(t.Context(), by(e, id, c))
			if err != nil {
				t.Fatalf("Accept = %v", err)
			}
			if len(got.PendingTypes) != 0 || string(got.Handle) == string(c.Handle) {
				t.Errorf("pending %v; want none, and a new handle", got.PendingTypes)
			}
			if n := len(e.events(t, id, "account.identifier_verified")); n != 1 {
				t.Errorf("%d identifier_verified events; want 1", n)
			}
			if ch := e.challenge(t, id, "invitation", "email"); !ch.Consumed {
				t.Errorf("invitation challenge %+v; want it consumed", ch)
			}
			_, err = e.inv.Accept(t.Context(), by(e, id, c))
			checkDomainCode(t, "accept again", err, domain.CodeChallengeClosed)
		})
	}
}

// TestAcceptLeavesInvitationUsable: every refusal of what the person gave writes nothing but the
// audit, so the same link accepts afterwards.
func TestAcceptLeavesInvitationUsable(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, true)
	e.registeredElsewhere(t, "phone", "+447400123999")
	id := e.invite(t, "web", inviteEmail)
	token := e.token(t, id)
	phone := map[string]string{"phone": invitePhone}
	for name, tc := range map[string]struct {
		edit func(*app.AcceptInvitation)
		want string
	}{
		"weak password":       {func(c *app.AcceptInvitation) { c.Password = flow.Secret("short") }, "PASSWORD_REJECTED"},
		"password with email": {func(c *app.AcceptInvitation) { c.Password = flow.Secret("grace.hopper@example.org") }, "PASSWORD_REJECTED"},
		"password with phone": {func(c *app.AcceptInvitation) { c.Password = flow.Secret(invitePhone) }, "PASSWORD_REJECTED"},
		"missing type":        {func(c *app.AcceptInvitation) { c.Identifiers = nil }, "VALIDATION_FAILED identifiers.phone: required"},
		"unknown type": {func(c *app.AcceptInvitation) {
			c.Identifiers = map[string]string{"phone": invitePhone, "username": "grace"}
		}, "IDENTIFIER_NOT_ALLOWED"},
		"the email": {func(c *app.AcceptInvitation) {
			c.Identifiers = map[string]string{"phone": invitePhone, "email": "other@example.org"}
		}, "VALIDATION_FAILED identifiers.email: not_allowed"},
		"bad phone":      {func(c *app.AcceptInvitation) { c.Identifiers = map[string]string{"phone": "+1555"} }, "IDENTIFIER_NOT_ALLOWED"},
		"taken phone":    {func(c *app.AcceptInvitation) { c.Identifiers = map[string]string{"phone": "+447400123999"} }, "IDENTIFIER_TAKEN"},
		"unknown locale": {func(c *app.AcceptInvitation) { c.Locale = "xx" }, "VALIDATION_FAILED locale: unknown"},
		"other origin":   {func(c *app.AcceptInvitation) { c.Origin = otherOrigin }, "ORIGIN_NOT_ALLOWED"},
	} {
		t.Run(name, func(t *testing.T) {
			before, audits := tables(t, e.su), len(e.audits(t, "invitation.accept"))
			cmd := acceptCmd(token)
			cmd.Identifiers = phone
			tc.edit(&cmd)
			_, err := e.inv.Accept(t.Context(), cmd)
			if got := field(err); got != tc.want {
				t.Errorf("Accept = %s; want %s", got, tc.want)
			}
			if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
				t.Errorf("tables changed:\n%s", diff)
			}
			if a := e.audits(t, "invitation.accept"); len(a) != audits+1 || a[len(a)-1]["code"] != strings.Fields(tc.want)[0] {
				t.Errorf("audit = %v; want one more, with the code", a)
			}
		})
	}
	cmd := acceptCmd(token)
	cmd.Identifiers = phone
	if _, err := e.inv.Accept(t.Context(), cmd); err != nil {
		t.Errorf("the same link afterwards = %v; want it accepted", err)
	}
}

// TestAcceptMisses: every flow and token that is not an open, unaccepted invitation answers the
// same CHALLENGE_CLOSED and changes nothing (I-20).
func TestAcceptMisses(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	reg := e.start(t, "web", "registrant@example.org")
	accepted := e.invite(t, "web", "accepted@example.org")
	used := e.token(t, accepted)
	done, err := e.inv.Accept(t.Context(), acceptCmd(used))
	if err != nil {
		t.Fatal(err)
	}
	expired := e.invite(t, "web", "expired@example.org")
	expiredToken := e.token(t, expired)
	e.exec(t, "UPDATE flows SET expires_at = now() - interval '1 second' WHERE account_id = ?", expired)
	pending := e.invite(t, "web", inviteEmail)
	resumed := e.resume(t, pending, inviteEmail)
	again := e.resume(t, pending, inviteEmail) // replaces the first resume's handle
	// An open resume link of an unaccepted invitation resumes it, and never accepts it.
	e.age(t)
	if err := e.reg.RequestResume(t.Context(), app.RequestResume{ClientID: "web", IdentifierType: "email", Value: inviteEmail, IP: mfaIP}); err != nil {
		t.Fatal(err)
	}
	resumeLink := e.challenge(t, pending, "resume", "email")
	if !resumeLink.Open || len(resumeLink.Secret) == 0 {
		t.Fatalf("resume challenge %+v; want it open", resumeLink)
	}
	// A handle that no resume gave: the email it would vouch for is not verified.
	unproven := e.invite(t, "web", "unproven@example.org")
	e.exec(t, "UPDATE flows SET handle_hash = ? WHERE account_id = ?", hashOf("guess"), unproven)
	// No path leaves an open invitation on an account past pending; accept refuses one all the same.
	active := e.invite(t, "web", "active@example.org")
	activeToken := e.token(t, active)
	e.exec(t, "UPDATE accounts SET status = 'active' WHERE id = ?", active)
	byHandle := func(id uuid.UUID, h flow.Secret) app.AcceptInvitation {
		return app.AcceptInvitation{FlowID: id, Handle: h, Password: flow.Secret(mfaPassword), IP: mfaIP}
	}
	for name, cmd := range map[string]app.AcceptInvitation{
		"used":                  acceptCmd(used),
		"accepted, by handle":   byHandle(done.FlowID, done.Handle),
		"expired":               acceptCmd(expiredToken),
		"account not pending":   acceptCmd(activeToken),
		"unknown token":         acceptCmd(flow.Secret("nothing")),
		"no token or handle":    acceptCmd(nil),
		"registration's link":   acceptCmd(e.challenge(t, reg.accountID, "verify_identifier", "email").Secret),
		"resume link":           acceptCmd(resumeLink.Secret),
		"registration's handle": byHandle(reg.flowID, reg.handle),
		"replaced handle":       byHandle(resumed.FlowID, resumed.Handle),
		"another flow's handle": byHandle(done.FlowID, again.Handle),
		"unverified email":      byHandle(e.flowOf(t, unproven).ID, flow.Secret("guess")),
	} {
		t.Run(name, func(t *testing.T) {
			before := tables(t, e.su)
			_, err := e.inv.Accept(t.Context(), cmd)
			checkDomainCode(t, "Accept", err, domain.CodeChallengeClosed)
			if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
				t.Errorf("tables changed:\n%s", diff)
			}
		})
	}
}

// TestAcceptTwiceConcurrent: of two accepts of one link at once, one wins and the other finds it
// closed; the winner's password stands.
func TestAcceptTwiceConcurrent(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	id := e.invite(t, "web", inviteEmail)
	token := e.token(t, id)
	// Both have found the flow open and hashed before either opens its transaction.
	var ready sync.WaitGroup
	ready.Add(2)
	e.regDeps.Hasher = meetingHasher{ready: &ready}
	e.build(t)
	var (
		wg   sync.WaitGroup
		errs [2]error
	)
	for i := range errs {
		wg.Go(func() {
			cmd := acceptCmd(token)
			cmd.Password = flow.Secret(fmt.Sprintf("%s number %d", mfaPassword, i))
			_, errs[i] = e.inv.Accept(context.Background(), cmd)
		})
	}
	wg.Wait()
	won := 0
	if errs[0] != nil {
		won = 1
	}
	if errs[won] != nil {
		t.Fatalf("both failed: %v", errs)
	}
	checkDomainCode(t, "the loser", errs[1-won], domain.CodeChallengeClosed)
	p, err := e.repo.PasswordCredential(t.Context(), id)
	if want := fmt.Sprintf("phc:%s number %d", mfaPassword, won); err != nil || p.Hash != want {
		t.Errorf("password = %v, %v; want the winner's", p.Hash, err)
	}
	if n := len(e.events(t, id, "account.identifier_verified")); n != 1 {
		t.Errorf("%d identifier_verified events; want 1", n)
	}
}

// meetingHasher returns each hash only once every caller has come.
type meetingHasher struct {
	pgHasher
	ready *sync.WaitGroup
}

func (h meetingHasher) Hash(ctx context.Context, pw []byte) (string, string, error) {
	h.ready.Done()
	h.ready.Wait()
	return h.pgHasher.Hash(ctx, pw)
}

// hookHasher runs before hashing, which is after the unlocked checks and before the transaction.
type hookHasher struct {
	pgHasher
	before func()
}

func (h hookHasher) Hash(ctx context.Context, pw []byte) (string, string, error) {
	h.before()
	return h.pgHasher.Hash(ctx, pw)
}

// TestAcceptEmailTakenRace: another account verifies the invited email after the accept's checks
// and before its transaction: IDENTIFIER_TAKEN, rolled back, and the same answer again (P-10).
func TestAcceptEmailTakenRace(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	id := e.invite(t, "web", inviteEmail)
	token := e.token(t, id)
	var before map[string]string
	var once sync.Once
	e.regDeps.Hasher = hookHasher{before: func() {
		once.Do(func() {
			e.registeredElsewhere(t, "email", inviteEmail)
			before = tables(t, e.su)
		})
	}}
	e.build(t)
	_, err := e.inv.Accept(t.Context(), acceptCmd(token))
	checkDomainCode(t, "Accept", err, domain.CodeIdentifierTaken)
	if before == nil {
		t.Fatal("the race did not happen")
	}
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("tables changed:\n%s", diff)
	}
	_, err = e.inv.Accept(t.Context(), acceptCmd(token))
	checkDomainCode(t, "accept again", err, domain.CodeIdentifierTaken)
}

// TestAcceptHashesOutsideTransaction checks G-4.
func TestAcceptHashesOutsideTransaction(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	token := e.token(t, e.invite(t, "web", inviteEmail))
	u := &txTracker{UnitOfWork: e.uow}
	e.regDeps.UnitOfWork = u
	e.regDeps.Hasher = &recoveryHasher{inTx: func() bool { return u.open.Load() > 0 }}
	e.build(t)
	if _, err := e.inv.Accept(t.Context(), acceptCmd(token)); err != nil {
		t.Errorf("Accept = %v", err)
	}
}

// TestAcceptLimits: L-12 counts each accept, and L-8 each message it will send; a refusal by
// either comes before the hash.
func TestAcceptLimits(t *testing.T) {
	t.Parallel()
	for _, rule := range []app.Rule{app.RuleVerifyIP, app.RuleSendIP} {
		t.Run(string(rule), func(t *testing.T) {
			t.Parallel()
			e := newInviteEnv(t, true)
			token := e.token(t, e.invite(t, "web", inviteEmail))
			rules := map[app.Rule]app.RateLimit{}
			for _, r := range app.Rules() {
				rules[r] = app.RateLimit{Limit: 1000, Window: time.Hour}
			}
			rules[rule] = app.RateLimit{Limit: 1, Window: time.Hour}
			limits, err := app.NewRateLimits(e.limiter, rules)
			if err != nil {
				t.Fatal(err)
			}
			if err := limits.CheckIP(t.Context(), rule, mfaIP); err != nil {
				t.Fatal(err)
			}
			h := &recoveryHasher{}
			e.regDeps.Limits, e.regDeps.Hasher = limits, h
			e.build(t)
			cmd := acceptCmd(token)
			cmd.Identifiers = map[string]string{"phone": invitePhone}
			_, err = e.inv.Accept(t.Context(), cmd)
			checkDomainCode(t, "Accept", err, domain.CodeRateLimited)
			if h.calls != 0 {
				t.Error("hashed for a refused request")
			}
		})
	}
}

// TestAcceptInvitationString: the command prints its identifier types without values or secrets.
func TestAcceptInvitationString(t *testing.T) {
	t.Parallel()
	c := acceptCmd(flow.Secret("the-token"))
	c.Handle, c.Identifiers = flow.Secret("the-handle"), map[string]string{"phone": invitePhone}
	for _, s := range []string{c.String(), fmt.Sprintf("%v %+v %#v %s", c, c, c, c), c.LogValue().String()} {
		for _, secret := range []string{"the-token", "the-handle", mfaPassword, invitePhone} {
			if strings.Contains(s, secret) {
				t.Errorf("%q holds %q", s, secret)
			}
		}
		if !strings.Contains(s, "phone") {
			t.Errorf("%q does not name the type", s)
		}
	}
}

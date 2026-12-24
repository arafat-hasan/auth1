package app_test

// The email change support starts, on PostgreSQL (TDD-02 §7.2, SDD D-11).

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

const (
	supportStart = "identifier_change.start_support"
	noticeAsked  = "auth.notice_email_change_requested"
)

// supportEnv is the identifier-change environment with support changes: plainID holds enrolEmail
// and the phone oldPhone.
type supportEnv struct {
	*identifierEnv
	support *app.SupportChange
}

func newSupportEnv(t *testing.T, opts ...identifierOption) *supportEnv {
	t.Helper()
	e := &supportEnv{identifierEnv: newIdentifierEnv(t, opts...)}
	var err error
	if e.support, err = app.NewSupportChange(e.change, controlDeps(t, e.mfaEnv).Idempotency); err != nil {
		t.Fatal(err)
	}
	e.do(t, func(ctx context.Context) error {
		if _, err := e.repo.GetForUpdate(ctx, e.plainID); err != nil {
			return err
		}
		return e.repo.AddIdentifier(ctx, e.plainID, account.NewIdentifier{ID: system.UUIDv7{}.New(), Type: "phone", Value: oldPhone, Verified: true})
	})
	return e
}

// cmd is a support change of plainID's email to value, through web.
func (e *supportEnv) cmd(value string) app.StartSupportChange {
	return app.StartSupportChange{AccountID: e.plainID, ClientID: "web", Type: "email", Value: value}
}

// begin starts cmd under key and returns what it rendered, with Start's error. As the handlers do, it
// renders a refusal by the send limits as 429.
func (e *supportEnv) begin(t *testing.T, key string, cmd app.StartSupportChange) (app.ChangeStarted, result, error) {
	t.Helper()
	var (
		r   result
		out app.ChangeStarted
	)
	resp, err := e.support.Start(t.Context(), write(key, cmd.Value), cmd, func(s app.ChangeStarted, err error) (app.IdempotentResponse, error) {
		switch {
		case hasDomainCode(err, domain.CodeResendTooSoon) || hasDomainCode(err, domain.CodeRateLimited):
			return app.IdempotentResponse{Status: 429}, nil
		case err != nil:
			return r.refusal(err), nil
		}
		out = s
		return app.IdempotentResponse{Status: 202, Body: []byte(s.FlowID.String())}, nil
	})
	r.resp = resp
	return out, r, err
}

func (e *supportEnv) mustBegin(t *testing.T, key, value string) app.ChangeStarted {
	t.Helper()
	s, r, err := e.begin(t, key, e.cmd(value))
	if err != nil || r.err != nil || r.resp.Status != 202 {
		t.Fatalf("start: %v, %v, %v", r.resp, r.err, err)
	}
	return s
}

// TestSupportChange: whatever confirm_old_email says, one link goes out, to the new address; the
// old email and the phone are told on request and on completion; confirming the link applies the
// change, whose event names the service and the person it acted for.
func TestSupportChange(t *testing.T) {
	t.Parallel()
	for name, opts := range map[string][]identifierOption{"required": nil, "notify": {withNotify}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newSupportEnv(t, opts...)
			oldID := e.identifierID(t, e.plainID, "email")
			s := e.mustBegin(t, "k", "  New@EXAMPLE.net ")
			if len(s.Handle) != 0 || !s.ExpiresAt.Equal(e.clock.Now().Add(challengeRules.LinkTTL)) {
				t.Errorf("handle of %d bytes, expires %v; want none and the links' lifetime", len(s.Handle), s.ExpiresAt)
			}
			if n := e.count(t, "SELECT count(*) FROM challenges WHERE flow_id = ?", s.FlowID); n != 1 {
				t.Errorf("%d links, want the new address's alone", n)
			}
			link := "auth.email_change_confirm_new " + app.ChallengeTargetRef(e.challenge(t, s.FlowID, flow.PurposeEmailChangeNew).ID)
			if m := e.messages(t); len(m) != 3 || m[0] != link {
				t.Errorf("messages %v, want the link and two notices", m)
			}
			told := e.noticeValues(t, noticeAsked)
			slices.Sort(told)
			if diff := cmp.Diff([]string{oldPhone, enrolEmail}, told); diff != "" {
				t.Errorf("told of the request (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(map[string]any{"outcome": "success", "flow_id": s.FlowID.String(), "kind": "email_change",
				"confirm_old": "support", "client_id": "web", "notices": float64(2)}, e.last(t, supportStart)); diff != "" {
				t.Errorf("audit (-want +got):\n%s", diff)
			}
			if ev := e.changedEvents(t, e.plainID); ev != nil || e.value(t, e.plainID, "email") != enrolEmail {
				t.Errorf("before the link: events %v, email %q", ev, e.value(t, e.plainID, "email"))
			}

			if got, err := e.link(t, e.secret(t, s.FlowID, flow.PurposeEmailChangeNew)); err != nil || !got.Complete {
				t.Fatalf("the link: %v, %v; want the change complete", got, err)
			}
			if v := e.value(t, e.plainID, "email"); v != newEmail || e.value(t, e.plainID, "phone") != oldPhone {
				t.Errorf("email %q, want %q and the phone kept", v, newEmail)
			}
			want := []map[string]any{{"account_id": e.plainID.String(), "identifier_type": "email",
				"identifier_id": e.identifierID(t, e.plainID, "email").String(), "previous_identifier_id": oldID.String(), "actor": ctlActor}}
			if diff := cmp.Diff(want, e.changedEvents(t, e.plainID)); diff != "" {
				t.Errorf("events (-want +got):\n%s", diff)
			}
			told = e.changedNotices(t)
			slices.Sort(told)
			if diff := cmp.Diff([]string{oldPhone, enrolEmail}, told); diff != "" {
				t.Errorf("told of the change (-want +got):\n%s", diff)
			}
			e.appliedAudit(t, emailConfirm, e.plainID, "email", oldID)
			if a := e.last(t, emailConfirm); a["confirm_old"] != "support" || a["notices"] != float64(2) {
				t.Errorf("confirmation audit %v, want confirm_old support and 2 notices", a)
			}
			e.leaksNothing(t, nil, enrolEmail, newEmail, oldPhone)
		})
	}
}

// TestSupportChangeAdds: an account that has no email gets one; only its phone can be told.
func TestSupportChangeAdds(t *testing.T) {
	t.Parallel()
	e := newSupportEnv(t)
	e.exec(t, "UPDATE identifiers SET retired_at = now() - interval '30 days' WHERE account_id = ? AND type = 'email'", e.plainID)
	s := e.mustBegin(t, "k", newEmail)
	if _, err := e.link(t, e.secret(t, s.FlowID, flow.PurposeEmailChangeNew)); err != nil {
		t.Fatal(err)
	}
	if v := e.value(t, e.plainID, "email"); v != newEmail {
		t.Errorf("email %q, want %q", v, newEmail)
	}
	for _, told := range [][]string{e.noticeValues(t, noticeAsked), e.changedNotices(t)} {
		if diff := cmp.Diff([]string{oldPhone}, told); diff != "" {
			t.Errorf("told (-want +got):\n%s", diff)
		}
	}
	if ev := e.changedEvents(t, e.plainID); len(ev) != 1 || ev[0]["previous_identifier_id"] != nil {
		t.Errorf("events %v, want one without a previous identifier", ev)
	}
}

// TestSupportChangeRefused: each refusal, stored under its key, writes nothing but its audit.
func TestSupportChangeRefused(t *testing.T) {
	t.Parallel()
	e := newSupportEnv(t)
	field := func(name, code string) []domain.FieldError { return []domain.FieldError{{Field: name, Code: code}} }
	status := func(s account.Status) func() {
		return func() {
			var reason *string
			if account.Restricted(s) {
				reason = strPtr("abuse")
			}
			e.exec(t, "UPDATE accounts SET status = ?, status_reason = ? WHERE id = ?", string(s), reason, e.plainID)
		}
	}
	for _, c := range []struct {
		name   string
		edit   func(c *app.StartSupportChange)
		before func()
		code   domain.Code
		fields []domain.FieldError
	}{
		{"unknown client", func(c *app.StartSupportChange) { c.ClientID = "nobody" }, nil, domain.CodeValidationFailed, field("client_id", domain.FieldUnknown)},
		{"client without links", func(c *app.StartSupportChange) { c.ClientID = "native" }, nil, domain.CodeValidationFailed, field("client_id", domain.FieldNotAllowed)},
		{"phone", func(c *app.StartSupportChange) { c.Type, c.Value = "phone", "+447400999888" }, nil, domain.CodeValidationFailed, field("identifier.type", domain.FieldNotAllowed)},
		{"not an address", func(c *app.StartSupportChange) { c.Value = "no address" }, nil, domain.CodeIdentifierNotAllowed, nil},
		{"own email", func(c *app.StartSupportChange) { c.Value = strings.ToUpper(enrolEmail) }, nil, domain.CodeValidationFailed, field("identifier.value", domain.FieldNotAllowed)},
		{"another's email", func(c *app.StartSupportChange) { c.Value = mfaEmail }, nil, domain.CodeIdentifierTaken, nil},
		{"unknown account", func(c *app.StartSupportChange) { c.AccountID = uuid.New() }, nil, domain.CodeNotFound, nil},
		{"pending", nil, status(account.StatusPending), domain.CodeStatusTransitionInvalid, nil},
		{"suspended", nil, status(account.StatusSuspended), domain.CodeStatusTransitionInvalid, nil},
		{"banned", nil, status(account.StatusBanned), domain.CodeStatusTransitionInvalid, nil},
		{"deleted", nil, status(account.StatusDeleted), domain.CodeStatusTransitionInvalid, nil},
	} {
		cmd := e.cmd(newEmail)
		if c.edit != nil {
			c.edit(&cmd)
		}
		if c.before != nil {
			c.before()
		}
		_, r, err := e.begin(t, c.name, cmd)
		if err != nil || codeOf(r.err) != c.code || !cmp.Equal(c.fields, fieldsOf(r.err), cmpEmpty) {
			t.Errorf("%s: %v (%v), %v; want %s on %v", c.name, r.err, fieldsOf(r.err), err, c.code, c.fields)
		}
		if a := e.last(t, supportStart); a["outcome"] != "failure" || a["code"] != string(c.code) {
			t.Errorf("%s: audit %v, want the refusal", c.name, a)
		}
	}
	if n := e.count(t, "SELECT (SELECT count(*) FROM flows) + (SELECT count(*) FROM outbox)"); n != 0 {
		t.Errorf("%d flows and messages written, want none", n)
	}
	e.leaksNothing(t, nil, enrolEmail, newEmail, mfaEmail, oldPhone)
}

// TestSupportChangeLimits: a send that L-7 or L-9 refuses rolls everything back, the notices and the
// end of an earlier change included, and leaves the key free.
func TestSupportChangeLimits(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		block func(t *testing.T, e *supportEnv, bidx []byte)
		code  domain.Code
	}{
		"L-7, the hour": {func(t *testing.T, e *supportEnv, bidx []byte) {
			e.exec(t, `INSERT INTO challenge_sends (challenge_id, send, target_bidx, sent_at)
				SELECT c.id, n + 1, ?, now() - n * interval '2 minutes'
				FROM (SELECT id FROM challenges LIMIT 1) c, generate_series(1, 5) n`, bidx)
		}, domain.CodeRateLimited},
		"L-7, the minute": {func(t *testing.T, e *supportEnv, bidx []byte) {
			e.exec(t, `INSERT INTO challenge_sends (challenge_id, send, target_bidx, sent_at)
				SELECT id, 9, ?, now() FROM challenges LIMIT 1`, bidx)
		}, domain.CodeResendTooSoon},
		"L-9": {func(t *testing.T, e *supportEnv, bidx []byte) {
			e.exec(t, `INSERT INTO challenges (id, flow_id, purpose, method, target_value, target_bidx, secret_mac, attempts, max_attempts,
				expires_at, closed_at, created_at) SELECT gen_random_uuid(), flow_id, 'sign_in', 'email_code', 'x', ?, 'x', 3, 3,
				now() + interval '1 hour', now(), now() FROM challenges LIMIT 1`, bidx)
		}, domain.CodeResendTooSoon},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newSupportEnv(t)
			first := e.mustBegin(t, "first", "first@example.net")
			c.block(t, e, e.index(t, "email", newEmail))
			before := tables(t, e.su)
			if _, _, err := e.begin(t, "k", e.cmd(newEmail)); codeOf(err) != c.code {
				t.Fatalf("start: %v, want %s", err, c.code)
			}
			if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
				t.Errorf("the refusal changed the tables:\n%s", diff)
			}
			if a := e.last(t, supportStart); a["outcome"] != "failure" || a["code"] != string(c.code) || e.flowEnd(t, first.FlowID) != "open" {
				t.Errorf("audit %v, earlier change %s; want the refusal and open", a, e.flowEnd(t, first.FlowID))
			}
			e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '2 hours'")
			e.exec(t, "UPDATE challenges SET closed_at = closed_at - interval '2 hours'")
			e.mustBegin(t, "k", newEmail)
		})
	}
}

// TestSupportChangeReplay: a retry answers the same flow and does nothing; the key with another
// address is refused; two at once start one change.
func TestSupportChangeReplay(t *testing.T) {
	t.Parallel()
	e := newSupportEnv(t)
	s := e.mustBegin(t, "k", newEmail)
	before := tables(t, e.su)
	if _, r, err := e.begin(t, "k", e.cmd(newEmail)); err != nil || r.resp.Status != 202 || string(r.resp.Body) != s.FlowID.String() {
		t.Errorf("replay: %v, %v; want the first answer", r.resp, err)
	}
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" || len(e.audits(t, supportStart)) != 1 {
		t.Errorf("a replay audited %d times or changed the tables:\n%s", len(e.audits(t, supportStart)), diff)
	}
	if _, _, err := e.begin(t, "k", e.cmd("other@example.net")); codeOf(err) != domain.CodeIdempotencyKeyReused {
		t.Errorf("the key with another address: %v, want IDEMPOTENCY_KEY_REUSED", err)
	}
	run := func() error {
		_, r, err := e.begin(t, "both", e.cmd("both@example.net"))
		return errors.Join(err, r.err)
	}
	if err := errors.Join(together(run, run)...); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, "SELECT count(*) FROM flows"); n != 2 {
		t.Errorf("%d flows, want one of each key", n)
	}
}

// TestSupportChangeReplaces: support's change ends the account's own, and the account's own ends
// support's.
func TestSupportChangeReplaces(t *testing.T) {
	t.Parallel()
	e := newSupportEnv(t, withNotify)
	own := e.mustStartEmail(t, "own@example.net")
	support := e.mustBegin(t, "k", newEmail)
	if end := e.flowEnd(t, own.FlowID); end != "replaced" {
		t.Errorf("the account's own change is %s, want replaced", end)
	}
	token := e.secret(t, support.FlowID, flow.PurposeEmailChangeNew)
	e.mustStartEmail(t, "own2@example.net")
	_, err := e.link(t, token)
	wantCode(t, err, domain.CodeChallengeClosed)
}

// TestSupportChangeTaken: an address that another account verifies before the link is used stays
// theirs: the account keeps its email, and nobody is told that it changed.
func TestSupportChangeTaken(t *testing.T) {
	t.Parallel()
	e := newSupportEnv(t)
	s := e.mustBegin(t, "k", newEmail)
	token := e.secret(t, s.FlowID, flow.PurposeEmailChangeNew)
	e.exec(t, "UPDATE identifiers SET value_bidx = ? WHERE account_id = ?", e.index(t, "email", newEmail), e.accountID)
	_, err := e.link(t, token)
	wantCode(t, err, domain.CodeIdentifierTaken)
	if a := e.last(t, emailConfirm); a["outcome"] != "failure" || a["code"] != string(domain.CodeIdentifierTaken) || a["confirm_old"] != "support" {
		t.Errorf("audit %v, want the refusal of a support change", a)
	}
	if v := e.value(t, e.plainID, "email"); v != enrolEmail || e.flowEnd(t, s.FlowID) != "identifier_taken" ||
		e.changedEvents(t, e.plainID) != nil || e.changedNotices(t) != nil {
		t.Errorf("email %q, flow %s, events %v, notices %v; want the old email and none", v, e.flowEnd(t, s.FlowID),
			e.changedEvents(t, e.plainID), e.changedNotices(t))
	}
}

// TestSupportChangeStatusAtConfirm: the link of an account suspended meanwhile applies nothing.
func TestSupportChangeStatusAtConfirm(t *testing.T) {
	t.Parallel()
	e := newSupportEnv(t)
	token := e.secret(t, e.mustBegin(t, "k", newEmail).FlowID, flow.PurposeEmailChangeNew)
	e.exec(t, "UPDATE accounts SET status = 'suspended', status_reason = 'abuse' WHERE id = ?", e.plainID)
	_, err := e.link(t, token)
	wantCode(t, err, domain.CodeChallengeClosed)
	if v := e.value(t, e.plainID, "email"); v != enrolEmail {
		t.Errorf("email %q, want the old one", v)
	}
	if a := e.last(t, emailConfirm); a["outcome"] != "failure" || a["confirm_old"] != "support" {
		t.Errorf("audit %v, want the refusal of a support change", a)
	}
}

func TestNewSupportChangeRefuses(t *testing.T) {
	t.Parallel()
	built := newIdentifierEnv(t).change // refused for its missing Idempotency alone
	for _, c := range []*app.IdentifierChange{nil, {}, built} {
		if s, err := app.NewSupportChange(c, nil); err == nil || s != nil {
			t.Errorf("NewSupportChange(built %t, nil) = %v, %v; want an error", c == built, s, err)
		}
	}
	cmd := app.StartSupportChange{Value: newEmail}
	for _, f := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(f, cmd); strings.Contains(got, newEmail) {
			t.Errorf("%s prints the address: %s", f, got)
		}
	}
}

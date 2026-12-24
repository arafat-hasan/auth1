package app_test

// The MFA reset on PostgreSQL (TDD-03 §6, SDD D-8, T-33), and what races it.

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// resetEnv is the self-service MFA environment with account control: accountID has TOTP, plainID
// has none.
type resetEnv struct {
	*myTOTPEnv
	deps app.AccountControlDeps
	ctl  *app.AccountControl
}

func newResetEnv(t *testing.T) *resetEnv {
	t.Helper()
	e := &resetEnv{myTOTPEnv: newMyTOTPEnv(t)}
	e.deps = controlDeps(t, e.mfaEnv)
	e.build(t)
	return e
}

func (e *resetEnv) build(t *testing.T) {
	t.Helper()
	var err error
	if e.ctl, err = app.NewAccountControl(e.deps, app.AccountControlOptions{}); err != nil {
		t.Fatal(err)
	}
}

func (e *resetEnv) reset(t *testing.T, key string, id uuid.UUID) result {
	t.Helper()
	var r result
	var err error
	if r.resp, err = e.ctl.ResetMFA(t.Context(), write(key, "x"), id, r.empty); err != nil {
		t.Fatalf("ResetMFA: %v", err)
	}
	return r
}

// factorRows counts the account's stored factors, confirmed or not, and recovery codes.
func (e *resetEnv) factorRows(t *testing.T, id uuid.UUID) int {
	t.Helper()
	return e.count(t, `SELECT (SELECT count(*) FROM totp_factors WHERE account_id = ?) +
		(SELECT count(*) FROM recovery_codes WHERE account_id = ?)`, id, id)
}

// eventsOf returns the types of the account's events, in order.
func (e *resetEnv) eventsOf(t *testing.T, id uuid.UUID) []string {
	t.Helper()
	return (&controlEnv{refreshEnv: &refreshEnv{mfaEnv: e.mfaEnv}}).allEvents(t, id)
}

// TestT33Reset: a reset erases the factor and the codes, revokes every session, tells the account
// and emits account.mfa_reset alone, whether the account is active, suspended or banned.
func TestT33Reset(t *testing.T) {
	t.Parallel()
	for _, s := range []account.Status{account.StatusActive, account.StatusSuspended, account.StatusBanned} {
		t.Run(string(s), func(t *testing.T) {
			t.Parallel()
			e := newResetEnv(t)
			id := e.accountID
			a, b := e.open(t, id, "web", nil), e.open(t, id, "native", nil)
			if account.Restricted(s) {
				e.exec(t, "UPDATE accounts SET status = ?, status_reason = 'abuse' WHERE id = ?", string(s), id)
			}
			before := e.version(t, id)
			for range 2 { // the second is a replay
				if r := e.reset(t, "k", id); r.err != nil || r.resp.Status != 204 {
					t.Fatalf("answer %v, %v; want 204", r.resp, r.err)
				}
			}
			if n := e.factorRows(t, id); n != 0 || e.live(t, a) || e.live(t, b) {
				t.Errorf("%d factor rows left, sessions live %t and %t", n, e.live(t, a), e.live(t, b))
			}
			if n := e.count(t, "SELECT count(*) FROM sessions WHERE account_id = ? AND revoke_reason = 'mfa_reset'", id); n != 2 {
				t.Errorf("%d sessions revoked as mfa_reset, want 2", n)
			}
			ev := e.events(t, id, app.EventMFAReset)
			want := map[string]any{"account_id": id.String(), "actor": ctlActor}
			if len(ev) != 1 || !cmp.Equal(want, ev[0].Data) || len(e.eventsOf(t, id)) != 1 || e.checkEvents(t, app.EventMFAReset) != 1 {
				t.Errorf("events %v, %v; want one: %v", e.eventsOf(t, id), ev, want)
			}
			wantNotice := []map[string]any{{"change": "reset", "occurred_at": e.clock.Now().Format(time.RFC3339)}}
			if diff := cmp.Diff(wantNotice, e.notices(t, message.NoticeMFAChanged)); diff != "" {
				t.Errorf("notices (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff([]map[string]any{{"outcome": "success", "changed": true, "sessions_revoked": float64(2)}},
				e.audits(t, "account.reset_mfa")); diff != "" {
				t.Errorf("audit (-want +got):\n%s", diff)
			}
			if got, err := e.repo.Get(t.Context(), id); err != nil || got.Status != s || got.Version != before+1 {
				t.Errorf("account %s at %d (%v), want %s at %d", got.Status, got.Version, err, s, before+1)
			}
		})
	}
}

// TestT33NextSignIn: after a reset the next sign-in enrols on a client that requires MFA and signs
// in on one that does not.
func TestT33NextSignIn(t *testing.T) {
	t.Parallel()
	e := newResetEnv(t)
	e.reset(t, "k", e.accountID)
	for client, want := range map[string]app.StepCode{"secure": app.StepMFAEnrolmentRequired, "web": ""} {
		res, err := e.signIn.Password(t.Context(), app.SignInPassword{ClientID: client, Type: "email", Value: mfaEmail,
			Password: flow.Secret(mfaPassword), IP: mfaIP})
		if err != nil {
			t.Fatal(err)
		}
		if (want == "") != (res.Tokens != nil) || res.Step != nil && res.Step.Code != want {
			t.Errorf("%s: tokens %t, step %v; want step %q", client, res.Tokens != nil, res.Step, want)
		}
	}
}

// TestResetWithoutFactor: with no confirmed factor nothing is reset, so no session is revoked and
// nobody is told; but a secret not yet confirmed is erased, so that it cannot become a factor.
func TestResetWithoutFactor(t *testing.T) {
	t.Parallel()
	e := newResetEnv(t)
	id := e.plainID
	cur, _ := e.browser(t, id)
	for i, started := range []bool{false, true} {
		var raw []byte
		if started {
			_, raw = e.enable(t, cur)
		}
		if r := e.reset(t, fmt.Sprint(i), id); r.err != nil || r.resp.Status != 204 {
			t.Fatalf("started %t: %v, %v; want 204", started, r.resp, r.err)
		}
		if n := e.factorRows(t, id); n != 0 || !e.live(t, cur) || len(e.eventsOf(t, id)) != 0 || len(e.notices(t, message.NoticeMFAChanged)) != 0 {
			t.Errorf("started %t: %d factor rows, live %t, events %v, notices %v; want an erased secret and no more",
				started, n, e.live(t, cur), e.eventsOf(t, id), e.notices(t, message.NoticeMFAChanged))
		}
		if started {
			_, err := e.confirmEnable(t, cur, e.code(raw, 0))
			checkDomainCode(t, "confirm after the reset", err, domain.CodeChallengeClosed)
		}
		if a := e.last(t, "account.reset_mfa"); a["changed"] != false || a["sessions_revoked"] != nil {
			t.Errorf("started %t: audit %v, want changed false", started, a)
		}
	}
}

// TestResetRefused: a pending or deleted account, an unknown one and a reused key.
func TestResetRefused(t *testing.T) {
	t.Parallel()
	e := newResetEnv(t)
	before := e.version(t, e.accountID)
	for _, s := range []account.Status{account.StatusPending, account.StatusDeleted} {
		e.exec(t, "UPDATE accounts SET status = ? WHERE id = ?", string(s), e.accountID)
		if r := e.reset(t, string(s), e.accountID); codeOf(r.err) != domain.CodeStatusTransitionInvalid {
			t.Errorf("%s: %v, want STATUS_TRANSITION_INVALID", s, r.err)
		}
		if a := e.last(t, "account.reset_mfa"); a["outcome"] != "failure" || a["code"] != "STATUS_TRANSITION_INVALID" {
			t.Errorf("%s: audit %v, want the refusal", s, a)
		}
	}
	if e.factorRows(t, e.accountID) != 1+len(mfaCodes) || e.version(t, e.accountID) != before {
		t.Error("a refused reset changed the account")
	}
	if r := e.reset(t, "gone", uuid.New()); codeOf(r.err) != domain.CodeNotFound {
		t.Errorf("unknown account: %v, want NOT_FOUND", r.err)
	}
	var r result
	if _, err := e.ctl.ResetMFA(t.Context(), write("pending", "other"), e.accountID, r.empty); codeOf(err) != domain.CodeIdempotencyKeyReused {
		t.Errorf("the key with another request: %v, want IDEMPOTENCY_KEY_REUSED", err)
	}
}

// TestResetEndsFlows: the sign-ins waiting for a second factor and the open replacement end as
// mfa_reset, with their secrets.
func TestResetEndsFlows(t *testing.T) {
	t.Parallel()
	e := newResetEnv(t)
	cur, _ := e.browser(t, e.accountID)
	waiting := e.password(t, "web", "")
	r := e.startReplacement(t, cur)
	e.reset(t, "k", e.accountID)
	if n := e.count(t, `SELECT count(*) FROM flows WHERE account_id = ? AND close_reason = 'mfa_reset' AND pending_secret IS NULL`, e.accountID); n != 2 {
		t.Errorf("%d flows ended as mfa_reset, want the sign-in and the replacement", n)
	}
	_, err := e.second(t, waiting.Handle, totpValue(e.totpNow()))
	checkDomainCode(t, "the waiting sign-in", err, domain.CodeChallengeClosed)
	if err := e.confirmWith(t, cur, r, e.code(r.raw, 0)); err == nil {
		t.Error("the replacement was confirmed after the reset")
	}
	if n := e.factorRows(t, e.accountID); n != 0 {
		t.Errorf("%d factor rows, want none", n)
	}
}

// TestResetEndsWaitingEnrolment: a sign-in waiting at forced enrolment, its secret drawn or not, can
// enrol nothing after a reset, though the account had no factor to reset.
func TestResetEndsWaitingEnrolment(t *testing.T) {
	t.Parallel()
	e := newResetEnv(t)
	drawn, waiting := e.enrolStep(t), e.enrolStep(t)
	raw := secretOf(t, e.start(t, drawn.Handle))
	e.reset(t, "k", e.plainID)
	_, err := e.enrol.Start(t.Context(), app.StartEnrolment{Handle: waiting.Handle, IP: mfaIP})
	checkDomainCode(t, "start after the reset", err, domain.CodeChallengeClosed)
	_, err = e.confirm(t, drawn.Handle, e.code(raw, 0))
	checkDomainCode(t, "confirm after the reset", err, domain.CodeChallengeClosed)
	if n := e.factorRows(t, e.plainID); n != 0 {
		t.Errorf("%d factor rows, want none", n)
	}
}

// TestResetRollsBack: a reset whose event or audit cannot be written changes nothing.
func TestResetRollsBack(t *testing.T) {
	t.Parallel()
	e := newResetEnv(t)
	cur, _ := e.browser(t, e.accountID)
	good := e.deps
	for name, broken := range map[string]func(d *app.AccountControlDeps){
		"event": func(d *app.AccountControlDeps) { d.Outbox = failOutbox{e.deps.Outbox} },
		"audit": func(d *app.AccountControlDeps) { d.Audit = &failingAudit{AuditWriter: e.audit, err: errOutbox} },
	} {
		e.deps = good
		broken(&e.deps)
		e.build(t)
		var r result
		if _, err := e.ctl.ResetMFA(t.Context(), write("k", "x"), e.accountID, r.empty); !errors.Is(err, errOutbox) {
			t.Errorf("%s: %v, want the failure", name, err)
		}
		if e.factorRows(t, e.accountID) != 1+len(mfaCodes) || !e.live(t, cur) || len(e.notices(t, message.NoticeMFAChanged)) != 0 {
			t.Errorf("%s: the reset left something changed", name)
		}
	}
	e.exec(t, "UPDATE identifiers SET retired_at = now() WHERE account_id = ?", e.accountID)
	e.deps = good
	e.build(t)
	e.reset(t, "k", e.accountID)
	if a := e.last(t, "account.reset_mfa"); a["notice_skipped"] != string(app.NoticeNoRecipient) || a["changed"] != true {
		t.Errorf("audit %v, want the reset with the notice skipped", a)
	}
}

// TestResetRaces: a reset against each step that confirms a factor, in both orders: the first is
// held with its locks until the other waits. No factor or recovery code is left. A reset that found a
// confirmed factor, the step's included, revokes every session, the step's included, and says so
// once; one that found none does neither.
func TestResetRaces(t *testing.T) {
	t.Parallel()
	type step struct {
		name string
		code domain.Code // what the step answers after the reset
		had  bool        // the account has a confirmed factor before the step
		// prepare returns the account and the step, built to audit through audit.
		prepare func(t *testing.T, e *resetEnv, audit app.AuditWriter) (uuid.UUID, func() error)
	}
	for _, s := range []step{
		{"forced enrolment", domain.CodeChallengeClosed, false, func(t *testing.T, e *resetEnv, audit app.AuditWriter) (uuid.UUID, func() error) {
			in := e.enrolStep(t)
			raw := secretOf(t, e.start(t, in.Handle))
			d := e.enrolDep
			d.Audit = audit
			enrol, err := app.NewEnrolment(d, e.enrolOpt)
			if err != nil {
				t.Fatal(err)
			}
			return e.plainID, func() error {
				_, err := enrol.Confirm(t.Context(), app.ConfirmEnrolment{Handle: in.Handle, Code: e.code(raw, 0), IP: mfaIP})
				return err
			}
		}},
		{"self-service enrolment", domain.CodeChallengeClosed, false, func(t *testing.T, e *resetEnv, audit app.AuditWriter) (uuid.UUID, func() error) {
			cur, _ := e.browser(t, e.plainID)
			_, raw := e.enable(t, cur)
			return e.plainID, func() error {
				_, err := e.auditedTOTP(t, audit).ConfirmEnable(t.Context(), cur, app.ConfirmTOTP{Code: e.code(raw, 0), Meta: app.RequestMeta{IP: mfaIP}})
				return err
			}
		}},
		{"replacement", domain.CodeTokenInvalid, true, func(t *testing.T, e *resetEnv, audit app.AuditWriter) (uuid.UUID, func() error) {
			cur, _ := e.browser(t, e.accountID)
			r := e.startReplacement(t, cur)
			return e.accountID, func() error {
				return e.auditedTOTP(t, audit).ConfirmReplacement(t.Context(), cur, app.ConfirmReplacement{FlowID: r.FlowID, Handle: r.Handle,
					Code: e.code(r.raw, 0), Meta: app.RequestMeta{IP: mfaIP}})
			}
		}},
	} {
		for _, resetFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, reset first %t", s.name, resetFirst), func(t *testing.T) {
				t.Parallel()
				e := newResetEnv(t)
				g := newGate(t)
				gated := gatedAudit{e.audit, g}
				var audit app.AuditWriter = gated
				if resetFirst {
					audit, e.deps.Audit = e.audit, gated
					e.build(t)
				}
				id, confirm := s.prepare(t, e, audit)
				var (
					r          result
					rerr, cerr error
				)
				reset := func() { _, rerr = e.ctl.ResetMFA(t.Context(), write("k", "x"), id, r.empty) }
				step := func() { cerr = confirm() }
				if resetFirst {
					e.inTurn(t, g, reset, step)
					if codeOf(cerr) != s.code {
						t.Errorf("after the reset: %v, want %s", cerr, s.code)
					}
				} else {
					e.inTurn(t, g, step, reset)
					if cerr != nil {
						t.Errorf("before the reset: %v", cerr)
					}
				}
				if rerr != nil || r.err != nil {
					t.Fatalf("reset: %v, %v", rerr, r.err)
				}
				if n := e.factorRows(t, id); n != 0 {
					t.Errorf("%d factor rows after the reset, want none", n)
				}
				told := 0
				if s.had || !resetFirst {
					told = 1
					live := e.count(t, "SELECT count(*) FROM sessions WHERE account_id = ? AND revoked_at IS NULL", id)
					revoked := e.count(t, "SELECT count(*) FROM sessions WHERE account_id = ? AND revoke_reason = 'mfa_reset'", id)
					if live != 0 || revoked == 0 {
						t.Errorf("%d sessions live and %d revoked by the reset, want none and the step's", live, revoked)
					}
				}
				if n := len(e.events(t, id, app.EventMFAReset)); n != told {
					t.Errorf("%d account.mfa_reset events, want %d", n, told)
				}
				if a := e.audits(t, "account.reset_mfa"); len(a) != 1 || a[0]["changed"] != (told == 1) {
					t.Errorf("audits %v, want one with changed %t", a, told == 1)
				}
			})
		}
	}
}

// auditedTOTP is the self-service MFA that audits through audit.
func (e *resetEnv) auditedTOTP(t *testing.T, audit app.AuditWriter) *app.MyTOTP {
	t.Helper()
	d := e.mdeps
	d.Audit = audit
	my, err := app.NewMyTOTP(d, e.mopts)
	if err != nil {
		t.Fatal(err)
	}
	return my
}

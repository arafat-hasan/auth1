package app_test

// Closing an account on PostgreSQL (TDD-02 §9, SDD D-5, T-27), and what races it.

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

func (e *controlEnv) close(t *testing.T, w app.ServiceWrite, id uuid.UUID) result {
	t.Helper()
	var r result
	var err error
	if r.resp, err = e.ctl.Close(t.Context(), w, id, r.empty); err != nil {
		t.Fatalf("Close: %v", err)
	}
	return r
}

// remains counts what a closed account must not have: a credential, a current identifier, a live
// session, an open flow or challenge, or a flow or challenge secret.
func (e *mfaEnv) remains(t *testing.T, id uuid.UUID) map[string]int {
	t.Helper()
	out := map[string]int{}
	for name, query := range map[string]string{
		"argon2 hash":    "SELECT count(*) FROM password_credentials WHERE account_id = ?",
		"factor":         "SELECT count(*) FROM totp_factors WHERE account_id = ?",
		"recovery codes": "SELECT count(*) FROM recovery_codes WHERE account_id = ?",
		"identifiers":    "SELECT count(*) FROM identifiers WHERE account_id = ? AND retired_at IS NULL",
		"sessions":       "SELECT count(*) FROM sessions WHERE account_id = ? AND revoked_at IS NULL",
		"flows": `SELECT count(*) FROM flows WHERE account_id = ?
			AND (completed_at IS NULL AND cancelled_at IS NULL OR pending_secret IS NOT NULL)`,
		"challenges": `SELECT count(*) FROM challenges c JOIN flows f ON f.id = c.flow_id WHERE f.account_id = ?
			AND (c.closed_at IS NULL OR c.secret IS NOT NULL)`,
	} {
		var n int
		if err := e.su.QueryRowContext(t.Context(), query, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			out[name] = n
		}
	}
	return out
}

// checkClosed checks that the account is deleted and that nothing of it can be used.
func (e *mfaEnv) checkClosed(t *testing.T, id uuid.UUID) {
	t.Helper()
	a, err := e.repo.Get(t.Context(), id)
	if err != nil || a.Status != account.StatusDeleted {
		t.Errorf("account %s (%v), want deleted", a.Status, err)
	}
	if left := e.remains(t, id); len(left) > 0 {
		t.Errorf("after the close there remain %v, want nothing", left)
	}
}

// TestT27Close: closing from every status erases every credential, releases the identifiers,
// revokes the sessions and emits account.deleted alone, with the service as its actor; nobody is
// written to.
func TestT27Close(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	for i, s := range []account.Status{account.StatusPending, account.StatusActive, account.StatusSuspended, account.StatusBanned} {
		t.Run(string(s), func(t *testing.T) {
			id := e.newAccount(t, string(s)+"@example.org", true)
			e.signedIn(t, id)
			e.put(t, id, s)
			before := e.version(t, id)

			if r := e.close(t, write(string(s), "x"), id); r.err != nil || r.resp.Status != 204 {
				t.Fatalf("answer %v, %v; want 204", r.resp, r.err)
			}
			e.checkClosed(t, id)
			var reason string
			if err := e.su.QueryRowContext(t.Context(), "SELECT revoke_reason FROM sessions WHERE account_id = ?", id).Scan(&reason); err != nil || reason != "account_deleted" {
				t.Errorf("session revoked for %q (%v), want account_deleted", reason, err)
			}
			ev := e.events(t, id, app.EventDeleted)
			want := map[string]any{"account_id": id.String(), "actor": ctlActor}
			if len(ev) != 1 || !cmp.Equal(want, ev[0].Data) || len(e.allEvents(t, id)) != 1 {
				t.Errorf("events %v, %v; want one: %v", e.allEvents(t, id), ev, want)
			}
			if n := e.checkEvents(t, app.EventDeleted); n != i+1 {
				t.Errorf("%d valid events, want %d", n, i+1)
			}
			if v := e.version(t, id); v != before+1 {
				t.Errorf("version %d, want %d", v, before+1)
			}
			a := e.audits(t, "account.close")
			wantAudit := map[string]any{"outcome": "success", "from": string(s), "changed": true,
				"flows_cancelled": float64(0), "sessions_revoked": float64(1)}
			if diff := cmp.Diff(wantAudit, a[len(a)-1]); diff != "" {
				t.Errorf("audit (-want +got):\n%s", diff)
			}
		})
	}
	var n int
	if err := e.su.QueryRowContext(t.Context(), "SELECT count(*) FROM outbox WHERE destination = 'delivery'").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d messages (%v), want none", n, err)
	}
	var actor, behalf string
	if err := e.su.QueryRowContext(t.Context(), `SELECT actor_kind || ' ' || actor_id, on_behalf FROM auth_audit
		WHERE action = 'account.close' LIMIT 1`).Scan(&actor, &behalf); err != nil || actor != "service "+ctlCaller || behalf != "staff:7f3c" {
		t.Errorf("audited as %q for %q (%v), want the caller and its actor", actor, behalf, err)
	}
}

// signedIn gives the account a live session.
func (e *controlEnv) signedIn(t *testing.T, id uuid.UUID) {
	t.Helper()
	(&reauthEnv{enrolEnv: &enrolEnv{mfaEnv: e.mfaEnv}, sessions: e.sessions}).open(t, id, "web", nil)
}

// TestCloseEveryFlowKind: one open flow of each kind, with a challenge and a pending secret: the
// close ends them all as account_closed and erases every secret (I-5).
func TestCloseEveryFlowKind(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	id, ids := e.user.ID, system.UUIDv7{}
	states := map[flow.Kind]flow.State{
		flow.KindRegistration:    flow.RegistrationState{PendingTypes: []string{"email"}},
		flow.KindInvitation:      flow.InvitationState{Roles: []string{"member"}, PendingTypes: []string{"email"}},
		flow.KindSignIn:          flow.SignInState{FirstFactor: flow.FirstFactorPassword, Step: flow.StepSecondFactor},
		flow.KindPasswordReset:   flow.PasswordResetState{},
		flow.KindEmailChange:     flow.EmailChangeState{ConfirmOld: flow.ConfirmOldNotify},
		flow.KindPhoneChange:     flow.PhoneChangeState{},
		flow.KindTOTPReplacement: flow.TOTPReplacementState{},
	}
	e.do(t, func(ctx context.Context) error {
		if _, err := e.repo.GetForUpdate(ctx, id); err != nil {
			return err
		}
		for _, k := range flow.Kinds() {
			if states[k] == nil {
				t.Fatalf("no state for the kind %s", k)
			}
			f, handle, mac := ids.New(), ids.New(), ids.New()
			if err := e.flows.Open(ctx, flow.NewFlow{ID: f, Kind: k, AccountID: id, ClientID: "web", HandleHash: handle[:],
				State: states[k], PendingSecret: flow.Secret("pending"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				return err
			}
			if err := e.flows.OpenChallenge(ctx, flow.NewChallengeRecord{ID: ids.New(), FlowID: f, Purpose: flow.PurposeResume,
				Method: flow.MethodEmailCode, TargetType: "email", TargetValue: "new@example.org", SecretMAC: mac[:],
				Secret: flow.Secret("123456"), MaxAttempts: 3, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				return err
			}
		}
		return nil
	})
	if n := e.remains(t, id); n["flows"] != len(flow.Kinds()) || n["challenges"] != len(flow.Kinds()) {
		t.Fatalf("before the close %v, want an open flow and challenge of every kind", n)
	}
	e.close(t, write("k", "x"), id)
	e.checkClosed(t, id)
	var closed int
	if err := e.su.QueryRowContext(t.Context(), "SELECT count(*) FROM flows WHERE account_id = ? AND close_reason = 'account_closed'", id).Scan(&closed); err != nil || closed != len(flow.Kinds()) {
		t.Errorf("%d flows closed as account_closed (%v), want %d", closed, err, len(flow.Kinds()))
	}
	if a := e.audits(t, "account.close"); len(a) != 1 || a[0]["flows_cancelled"] != float64(len(flow.Kinds())) {
		t.Errorf("audit %v, want flows_cancelled %d", a, len(flow.Kinds()))
	}
}

// closeAccount closes the account of another environment's database.
func (e *mfaEnv) closeAccount(t *testing.T, id uuid.UUID) {
	t.Helper()
	ctl, err := app.NewAccountControl(controlDeps(t, e), app.AccountControlOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if r := (&controlEnv{ctl: ctl}).close(t, write("close-"+id.String(), id.String()), id); r.err != nil || r.resp.Status != 204 {
		t.Fatalf("close: %v, %v; want 204", r.resp, r.err)
	}
	e.checkClosed(t, id)
	if n := len(e.events(t, id, app.EventDeleted)); n != 1 {
		t.Errorf("%d account.deleted events, want 1", n)
	}
}

// TestCloseInvitation: closing an invited account, before or after it accepted, ends its invitation,
// and the address can be invited again as another account.
func TestCloseInvitation(t *testing.T) {
	t.Parallel()
	for _, accepted := range []bool{false, true} {
		t.Run(fmt.Sprintf("accepted %t", accepted), func(t *testing.T) {
			t.Parallel()
			e := newInviteEnv(t, false)
			id := e.invite(t, "web", inviteEmail)
			token := e.token(t, id)
			next := func() error { _, err := e.inv.Accept(t.Context(), acceptCmd(token)); return err }
			if accepted {
				r := e.accept(t, id, "")
				next = func() error { _, err := e.complete(t, r); return err }
			}
			e.closeAccount(t, id)
			checkDomainCode(t, "the next step", next(), domain.CodeChallengeClosed)
			e.checkClosed(t, id)
			e.age(t)
			if again := e.invite(t, "web", inviteEmail); again == id {
				t.Error("the address was invited as the closed account")
			}
		})
	}
}

// TestCloseRegistration: closing an account whose registration is verified but not complete ends the
// registration.
func TestCloseRegistration(t *testing.T) {
	t.Parallel()
	e := newCompleteEnv(t)
	r := e.verified(t, "web", "grace@example.org")
	e.closeAccount(t, r.accountID)
	_, err := e.complete(t, r)
	checkDomainCode(t, "complete", err, domain.CodeChallengeClosed)
	e.checkClosed(t, r.accountID)
}

// TestCloseAgain: closing a closed account, under a new key, answers 204 and emits nothing; a
// replay does not even audit; a reused key and an unknown account are refused.
func TestCloseAgain(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	id := e.user.ID
	for range 2 {
		if r := e.close(t, write("1", "x"), id); r.resp.Status != 204 {
			t.Fatalf("answer %v, want 204", r.resp)
		}
	}
	if a := e.audits(t, "account.close"); len(a) != 1 {
		t.Errorf("audits after a replay %v, want one", a)
	}
	if r := e.close(t, write("2", "x"), id); r.err != nil || r.resp.Status != 204 || len(e.allEvents(t, id)) != 1 {
		t.Errorf("closed again: %v, %v, events %v; want 204 and no new event", r.resp, r.err, e.allEvents(t, id))
	}
	a := e.audits(t, "account.close")
	if len(a) != 2 || a[1]["changed"] != false || a[1]["from"] != "deleted" {
		t.Errorf("audits %v, want the second unchanged", a)
	}
	if r := e.close(t, write("3", "x"), uuid.New()); codeOf(r.err) != domain.CodeNotFound {
		t.Errorf("unknown account: %v, want NOT_FOUND", r.err)
	}
	var r result
	if _, err := e.ctl.Close(t.Context(), write("1", "y"), id, r.empty); codeOf(err) != domain.CodeIdempotencyKeyReused {
		t.Errorf("the key with another request: %v, want IDEMPOTENCY_KEY_REUSED", err)
	}
}

// TestCloseSameKeyAtOnce: two requests under one key at once close the account once.
func TestCloseSameKeyAtOnce(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	g := newGate(t)
	e.deps.Audit = gatedAudit{e.audit, g}
	e.build(t)
	var rs [2]result
	var errs [2]error
	run := func(i int) func() {
		return func() {
			rs[i].resp, errs[i] = e.ctl.Close(context.Background(), write("k", "x"), e.user.ID, rs[i].empty)
		}
	}
	e.inTurn(t, g, run(0), run(1))
	for i := range rs {
		if errs[i] != nil || rs[i].resp.Status != 204 {
			t.Errorf("request %d: %v, %v; want 204", i, rs[i].resp, errs[i])
		}
	}
	if len(e.allEvents(t, e.user.ID)) != 1 || len(e.audits(t, "account.close")) != 1 {
		t.Errorf("events %v, audits %v; want one each", e.allEvents(t, e.user.ID), e.audits(t, "account.close"))
	}
}

// TestCloseRollsBack: a close whose event or audit cannot be written changes nothing and leaves its
// key free.
func TestCloseRollsBack(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	s := e.login(t, "web")
	good := e.deps
	for name, broken := range map[string]func(d *app.AccountControlDeps){
		"event": func(d *app.AccountControlDeps) { d.Outbox = failOutbox{e.deps.Outbox} },
		"audit": func(d *app.AccountControlDeps) { d.Audit = &failingAudit{AuditWriter: e.audit, err: errOutbox} },
	} {
		e.deps = good
		broken(&e.deps)
		e.build(t)
		var r result
		if _, err := e.ctl.Close(t.Context(), write("k", "x"), e.user.ID, r.empty); !errors.Is(err, errOutbox) {
			t.Errorf("%s: %v, want the failure", name, err)
		}
		a, err := e.repo.Get(t.Context(), e.user.ID)
		if left := e.remains(t, e.user.ID); err != nil || a.Status != account.StatusActive || left["argon2 hash"] != 1 ||
			left["identifiers"] != 1 || e.revokeReason(t, s) != "" {
			t.Errorf("%s: %s with %v, session %q; want nothing changed", name, a.Status, left, e.revokeReason(t, s))
		}
	}
	e.deps = good
	e.build(t)
	if r := e.close(t, write("k", "x"), e.user.ID); r.resp.Status != 204 {
		t.Errorf("the key afterwards: %v, want 204", r.resp)
	}
	e.checkClosed(t, e.user.ID)
}

// raceClose runs op against a close of id, in both orders: the first is held at the end of its
// transaction, with its locks, until the other waits for one. op is built with the audit and the
// access issuer that hold it. Either way nothing of the account is left; an op that came second is
// refused with code.
func raceClose(t *testing.T, code domain.Code, setup func(t *testing.T) (m *mfaEnv, id uuid.UUID, op func(app.AuditWriter, app.AccessIssuer) func() error)) {
	t.Helper()
	for _, closeFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("close first %t", closeFirst), func(t *testing.T) {
			t.Parallel()
			m, id, build := setup(t)
			g := newGate(t)
			d := controlDeps(t, m)
			op := build(gatedAudit{m.audit, g}, gatedAccess{&syncAccess{}, g})
			if closeFirst {
				d.Audit = gatedAudit{m.audit, g}
				op = build(m.audit, &syncAccess{})
			}
			ctl, err := app.NewAccountControl(d, app.AccountControlOptions{})
			if err != nil {
				t.Fatal(err)
			}
			var (
				r           result
				cerr, opErr error
			)
			closing := func() { _, cerr = ctl.Close(context.Background(), write("k", "x"), id, r.empty) }
			racing := func() { opErr = op() }
			if closeFirst {
				m.inTurn(t, g, closing, racing)
				if codeOf(opErr) != code {
					t.Errorf("after the close: %v, want %s", opErr, code)
				}
			} else {
				m.inTurn(t, g, racing, closing)
				if opErr != nil {
					t.Errorf("before the close: %v", opErr)
				}
			}
			if cerr != nil || r.err != nil {
				t.Fatalf("close: %v, %v", cerr, r.err)
			}
			m.checkClosed(t, id)
		})
	}
}

func TestCloseRacesSignIn(t *testing.T) {
	t.Parallel()
	raceClose(t, domain.CodeInvalidCredentials, func(t *testing.T) (*mfaEnv, uuid.UUID, func(app.AuditWriter, app.AccessIssuer) func() error) {
		e := newRefreshEnv(t)
		return e.mfaEnv, e.user.ID, func(audit app.AuditWriter, _ app.AccessIssuer) func() error {
			d := e.deps
			d.Audit = audit
			s, err := app.NewSignIn(d, e.opts)
			if err != nil {
				t.Fatal(err)
			}
			return func() error {
				_, err := s.Password(context.Background(), app.SignInPassword{ClientID: "web", Type: "email", Value: refreshEmail,
					Password: flow.Secret(mfaPassword), IP: mfaIP})
				return err
			}
		}
	})
}

func TestCloseRacesRefresh(t *testing.T) {
	t.Parallel()
	raceClose(t, domain.CodeSessionInvalid, func(t *testing.T) (*mfaEnv, uuid.UUID, func(app.AuditWriter, app.AccessIssuer) func() error) {
		e := newRefreshEnv(t)
		s := e.login(t, "native")
		return e.mfaEnv, e.user.ID, func(_ app.AuditWriter, access app.AccessIssuer) func() error {
			d := e.rdeps
			d.Access = access
			r, err := app.NewRefresh(d, e.ropts)
			if err != nil {
				t.Fatal(err)
			}
			return func() error {
				_, err := r.Refresh(context.Background(), app.RefreshCommand{Token: s.Refresh, Transport: app.RefreshByBody, IP: mfaIP})
				return err
			}
		}
	})
}

func TestCloseRacesReset(t *testing.T) {
	t.Parallel()
	raceClose(t, domain.CodeChallengeClosed, func(t *testing.T) (*mfaEnv, uuid.UUID, func(app.AuditWriter, app.AccessIssuer) func() error) {
		e := newRecoveryEnv(t)
		const email = "reset@example.org"
		id := e.newAccount(t, email, false)
		token, started := e.started(t, email)
		return e.mfaEnv, id, func(audit app.AuditWriter, _ app.AccessIssuer) func() error {
			d := e.deps
			d.Audit = audit
			rec, err := app.NewRecovery(d, e.opts)
			if err != nil {
				t.Fatal(err)
			}
			return func() error {
				return rec.Complete(context.Background(), app.CompleteReset{FlowID: started.FlowID, Token: token,
					NewPassword: []byte("another battery staple"), IP: mfaIP})
			}
		}
	})
}

func TestCloseRacesLink(t *testing.T) {
	t.Parallel()
	raceClose(t, domain.CodeChallengeClosed, func(t *testing.T) (*mfaEnv, uuid.UUID, func(app.AuditWriter, app.AccessIssuer) func() error) {
		e := newIdentifierEnv(t, withNotify)
		token := e.secret(t, e.mustStartEmail(t, "new@example.org").FlowID, flow.PurposeEmailChangeNew)
		return e.mfaEnv, e.plainID, func(audit app.AuditWriter, _ app.AccessIssuer) func() error {
			d := e.ideps
			d.Audit = audit
			c, err := app.NewIdentifierChange(d, e.iopts)
			if err != nil {
				t.Fatal(err)
			}
			rd := e.regDeps
			rd.EmailChange = c
			reg, err := app.NewRegistration(rd, e.regOpts)
			if err != nil {
				t.Fatal(err)
			}
			return func() error {
				_, err := reg.ConfirmLink(context.Background(), app.ConfirmLink{Token: token, IP: mfaIP})
				return err
			}
		}
	})
}

func TestCloseRacesAcceptance(t *testing.T) {
	t.Parallel()
	raceClose(t, domain.CodeChallengeClosed, func(t *testing.T) (*mfaEnv, uuid.UUID, func(app.AuditWriter, app.AccessIssuer) func() error) {
		e := newInviteEnv(t, false)
		id := e.invite(t, "web", inviteEmail)
		cmd := acceptCmd(e.token(t, id))
		return e.mfaEnv, id, func(audit app.AuditWriter, _ app.AccessIssuer) func() error {
			rd := e.regDeps
			rd.Audit = audit
			reg, err := app.NewRegistration(rd, e.regOpts)
			if err != nil {
				t.Fatal(err)
			}
			d := e.ideps
			d.Registration = reg
			inv, err := app.NewInvitations(d, e.iopts)
			if err != nil {
				t.Fatal(err)
			}
			return func() error {
				_, err := inv.Accept(context.Background(), cmd)
				return err
			}
		}
	})
}

func TestCloseRacesCompletion(t *testing.T) {
	t.Parallel()
	raceClose(t, domain.CodeChallengeClosed, func(t *testing.T) (*mfaEnv, uuid.UUID, func(app.AuditWriter, app.AccessIssuer) func() error) {
		e := newCompleteEnv(t)
		r := e.verified(t, "web", "grace@example.org")
		return e.mfaEnv, r.accountID, func(audit app.AuditWriter, _ app.AccessIssuer) func() error {
			d := e.regDeps
			d.Audit = audit
			reg, err := app.NewRegistration(d, e.regOpts)
			if err != nil {
				t.Fatal(err)
			}
			return func() error {
				_, err := reg.Complete(context.Background(), app.CompleteRegistration{FlowID: r.flowID, Handle: r.handle, IP: mfaIP})
				return err
			}
		}
	})
}

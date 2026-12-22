package app_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/password"
)

const changeAction = "password.change"

type changeEnv struct {
	*reauthEnv
	cdeps  app.PasswordChangeDeps
	change *app.PasswordChange
}

var changePolicy = password.Policy{MinLength: 12, MaxLength: 128}

func newChangeEnv(t *testing.T) *changeEnv {
	t.Helper()
	e := &changeEnv{reauthEnv: newReauthEnv(t)}
	e.cdeps = app.PasswordChangeDeps{Reauth: e.reauth, Accounts: e.accounts, Flows: e.flows, Sessions: e.sessions, Notices: e.deps.Notices,
		Outbox: postgres.NewOutbox(e.db, system.UUIDv7{}), Hasher: e.hasher, Registry: e.deps.Registry, Clock: e.clock}
	var err error
	if e.change, err = app.NewPasswordChange(e.cdeps, changePolicy); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *changeEnv) to(t *testing.T, cur app.CurrentSession, p app.ReauthProof, pw string) error {
	t.Helper()
	return e.change.Change(t.Context(), cur, app.ChangePassword{Proof: p, NewPassword: flow.Secret(pw), Meta: app.RequestMeta{IP: mfaIP}})
}

func (e *changeEnv) hash(t *testing.T, id uuid.UUID) string {
	t.Helper()
	pc, err := e.repo.PasswordCredential(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return pc.Hash
}

// reason returns the session's revoke_reason, "" while live.
func (e *changeEnv) reason(t *testing.T, cur app.CurrentSession) string {
	t.Helper()
	var r string
	if err := e.su.QueryRowContext(t.Context(), "SELECT coalesce(revoke_reason, '') FROM sessions WHERE id = ?", cur.SessionID).Scan(&r); err != nil {
		t.Fatal(err)
	}
	return r
}

// TestChangePassword: the new hash is stored, with one notice, event and audit, in one version.
func TestChangePassword(t *testing.T) {
	t.Parallel()
	e := newChangeEnv(t)
	cur, _ := e.browser(t, e.accountID)
	version := e.version(t, e.accountID)
	if err := e.to(t, cur, proof(mfaPassword, totpValue(e.totpNow())), newPassword); err != nil {
		t.Fatal(err)
	}
	if got := e.hash(t, e.accountID); got != "phc:"+newPassword {
		t.Errorf("hash = %q, want the new password's", got)
	}
	if v := e.version(t, e.accountID); v != version+1 {
		t.Errorf("version %d, want %d", v, version+1)
	}
	got := e.notices(t, message.NoticePasswordChanged)
	if len(got) != 1 || got[0]["how"] != "changed" || got[0]["occurred_at"] == nil {
		t.Errorf("notices %v, want one (changed)", got)
	}
	if n := e.checkEvents(t, app.EventPasswordChanged); n != 1 {
		t.Errorf("%d account.password_changed events, want 1", n)
	}
	want := []map[string]any{{"outcome": "success", "bucket": "device", "second_factor": "totp", "sessions_revoked": float64(0)}}
	if diff := cmp.Diff(want, e.audits(t, changeAction)); diff != "" {
		t.Errorf("audit (-want +got):\n%s", diff)
	}
	if strings.Contains(e.logs.String(), newPassword) {
		t.Error("the new password is in the log")
	}
}

// TestChangePasswordNeedsSecondFactor is T-32 for the password change.
func TestChangePasswordNeedsSecondFactor(t *testing.T) {
	t.Parallel()
	e := newChangeEnv(t)
	cur, _ := e.browser(t, e.accountID)
	other, _ := e.browser(t, e.accountID)
	checkDomainCode(t, "no factor", e.to(t, cur, proof(mfaPassword), newPassword), domain.CodeReauthenticationRequired)
	if e.hash(t, e.accountID) != "phc:"+mfaPassword || e.reason(t, other) != "" || e.failures(t, e.accountID) != 1 {
		t.Errorf("a refused change wrote, or did not count: failures %d", e.failures(t, e.accountID))
	}
	plain, _ := e.browser(t, e.plainID)
	if err := e.to(t, plain, proof(mfaPassword), newPassword); err != nil {
		t.Errorf("without TOTP the password alone: %v", err)
	}
}

// TestChangePasswordRevokesOthers: every session but the caller's ends, for password_changed.
func TestChangePasswordRevokesOthers(t *testing.T) {
	t.Parallel()
	e := newChangeEnv(t)
	cur, _ := e.browser(t, e.plainID)
	a, _ := e.browser(t, e.plainID)
	b := e.open(t, e.plainID, "native", nil)
	stranger, _ := e.browser(t, e.accountID)
	if err := e.to(t, cur, proof(mfaPassword), newPassword); err != nil {
		t.Fatal(err)
	}
	got := []string{e.reason(t, cur), e.reason(t, a), e.reason(t, b), e.reason(t, stranger)}
	if diff := cmp.Diff([]string{"", "password_changed", "password_changed", ""}, got); diff != "" {
		t.Errorf("revoke reasons of caller, two others, another account (-want +got):\n%s", diff)
	}
	if au := e.audits(t, changeAction); len(au) != 1 || au[0]["sessions_revoked"] != float64(2) {
		t.Errorf("audit %v, want 2 sessions revoked", au)
	}
}

// TestChangePasswordRejected: a new password the policy refuses writes nothing, and the code sent
// with it stays usable.
func TestChangePasswordRejected(t *testing.T) {
	t.Parallel()
	e := newChangeEnv(t)
	cur, _ := e.browser(t, e.accountID)
	other, _ := e.browser(t, e.accountID)
	version := e.version(t, e.accountID)
	p := proof(mfaPassword, totpValue(e.totpNow()))
	de := domainError(t, "weak", e.to(t, cur, p, mfaEmail), domain.CodePasswordRejected)
	if diff := cmp.Diff([]string{"contains_identifier"}, de.Reasons); diff != "" {
		t.Errorf("reasons (-want +got):\n%s", diff)
	}
	if e.hash(t, e.accountID) != "phc:"+mfaPassword || e.reason(t, other) != "" || e.version(t, e.accountID) != version {
		t.Error("a rejected password wrote something")
	}
	if err := e.to(t, cur, p, newPassword); err != nil {
		t.Errorf("the same code with a good password: %v", err)
	}
}

// TestChangePasswordRejectionWaits: a weak new password does not tell a right current password
// from a wrong one: until the second factor passes, the answer is REAUTHENTICATION_REQUIRED.
func TestChangePasswordRejectionWaits(t *testing.T) {
	t.Parallel()
	e := newChangeEnv(t)
	cur, _ := e.browser(t, e.accountID)
	for name, p := range map[string]app.ReauthProof{
		"wrong password": proof("nope", totpValue(e.totpNow())),
		"missing factor": proof(mfaPassword),
		"wrong factor":   proof(mfaPassword, totpValue(e.wrongTOTP())),
	} {
		checkDomainCode(t, name, e.to(t, cur, p, "short"), domain.CodeReauthenticationRequired)
	}
}

// TestChangePasswordEqualWork: a wrong password, a missing factor and a wrong factor run as many
// hashes as a right password, whether the new password is good or weak.
func TestChangePasswordEqualWork(t *testing.T) {
	t.Parallel()
	e := newChangeEnv(t)
	cur, _ := e.browser(t, e.accountID)
	for pw, want := range map[string]int{newPassword: 2, "short": 1} {
		for name, p := range map[string]app.ReauthProof{
			"wrong password": proof("nope", totpValue(e.wrongTOTP())),
			"missing factor": proof(mfaPassword),
			"wrong factor":   proof(mfaPassword, totpValue(e.wrongTOTP())),
		} {
			runs := e.hasher.runs()
			checkDomainCode(t, name, e.to(t, cur, p, pw), domain.CodeReauthenticationRequired)
			if n := e.hasher.runs() - runs; n != want {
				t.Errorf("%s, new password %q: %d hashes, want %d", name, pw, n, want)
			}
		}
	}
}

// TestChangePasswordRace: of two changes with the same current password, one applies.
func TestChangePasswordRace(t *testing.T) {
	t.Parallel()
	e := newChangeEnv(t)
	cur, _ := e.browser(t, e.plainID)
	var (
		wg   sync.WaitGroup
		errs [2]error
		pws  = [2]string{newPassword + " one", newPassword + " two"}
	)
	arrived, both := make(chan struct{}, 2), make(chan struct{})
	go func() { <-arrived; <-arrived; close(both) }()
	e.hasher.onHash = func() { // both have verified the password by now
		arrived <- struct{}{}
		select {
		case <-both:
		case <-time.After(30 * time.Second):
			t.Error("the other change never reached its hash")
		}
	}
	for i := range 2 {
		wg.Go(func() { errs[i] = e.to(t, cur, proof(mfaPassword), pws[i]) })
	}
	wg.Wait()
	won := 0
	if errs[0] != nil {
		won = 1
	}
	if errs[won] != nil {
		t.Fatalf("both failed: %v", errs)
	}
	checkDomainCode(t, "the loser", errs[1-won], domain.CodeReauthenticationRequired)
	if got := e.hash(t, e.plainID); got != "phc:"+pws[won] {
		t.Errorf("stored %q, want the winner's", got)
	}
}

// TestChangePasswordSame: a new password equal to the current one is allowed.
func TestChangePasswordSame(t *testing.T) {
	t.Parallel()
	e := newChangeEnv(t)
	cur, _ := e.browser(t, e.plainID)
	if err := e.to(t, cur, proof(mfaPassword), mfaPassword); err != nil {
		t.Error(err)
	}
}

// noEventOutbox fails every event.
type noEventOutbox struct{ app.OutboxWriter }

func (noEventOutbox) Event(context.Context, string, uuid.UUID, any) error { return errInjected }

// TestChangePasswordRollsBack: when the event cannot be written, nothing changes (I-7).
func TestChangePasswordRollsBack(t *testing.T) {
	t.Parallel()
	e := newChangeEnv(t)
	cur, _ := e.browser(t, e.plainID)
	other, _ := e.browser(t, e.plainID)
	d := e.cdeps
	d.Outbox = noEventOutbox{d.Outbox}
	var err error
	if e.change, err = app.NewPasswordChange(d, changePolicy); err != nil {
		t.Fatal(err)
	}
	before := tables(t, e.su)
	if err := e.to(t, cur, proof(mfaPassword), newPassword); !errors.Is(err, errInjected) {
		t.Fatalf("Change = %v, want the injected failure", err)
	}
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a failed change wrote (-before +after):\n%s", diff)
	}
	if e.reason(t, other) != "" {
		t.Error("the other session was revoked")
	}
}

func TestNewPasswordChangeRefuses(t *testing.T) {
	t.Parallel()
	if _, err := app.NewPasswordChange(app.PasswordChangeDeps{}, changePolicy); err == nil || !strings.Contains(err.Error(), "Reauth") {
		t.Errorf("no dependencies: %v", err)
	}
	cmd := app.ChangePassword{Proof: proof(mfaPassword), NewPassword: flow.Secret(newPassword)}
	if out := printed(cmd); strings.Contains(out, mfaPassword) || strings.Contains(out, newPassword) {
		t.Errorf("ChangePassword prints a secret: %s", out)
	}
}

// TestChangePasswordEndsSignIns: a sign-in that passed the old password and waits for its second
// step cannot end in a session, or enrol a factor, after the change.
func TestChangePasswordEndsSignIns(t *testing.T) {
	t.Parallel()
	e := newChangeEnv(t)
	cur, _ := e.browser(t, e.accountID)
	step := e.password(t, "web", "")
	if err := e.to(t, cur, proof(mfaPassword, recoveryValue(mfaCodes[0])), newPassword); err != nil {
		t.Fatal(err)
	}
	if _, cancelled, reason, _ := e.flowState(t, step.FlowID); !cancelled || reason != "password_changed" {
		t.Errorf("flow cancelled %t (%s), want password_changed", cancelled, reason)
	}
	_, err := e.second(t, step.Handle, totpValue(e.totpNow()))
	checkDomainCode(t, "second factor", err, domain.CodeChallengeClosed)

	plain, _ := e.browser(t, e.plainID)
	fresh, begun := e.enrolStep(t), e.started(t) // before and after the enrolment's start
	if err := e.to(t, plain, proof(mfaPassword), newPassword); err != nil {
		t.Fatal(err)
	}
	_, err = e.enrol.Start(t.Context(), app.StartEnrolment{Handle: fresh.Handle, IP: mfaIP})
	checkDomainCode(t, "start enrolment", err, domain.CodeChallengeClosed)
	_, err = e.confirm(t, begun.step.Handle, e.code(begun.raw, 0))
	checkDomainCode(t, "confirm enrolment", err, domain.CodeChallengeClosed)
	if n := e.count(t, "SELECT count(*) FROM totp_factors WHERE account_id = ? AND confirmed_at IS NOT NULL", e.plainID); n != 0 {
		t.Error("the old password enrolled a second factor")
	}
}

// TestChangePasswordOverloaded: no slot for the second hash is ErrOverloaded whether or not the
// password was right, and changes nothing.
func TestChangePasswordOverloaded(t *testing.T) {
	t.Parallel()
	e := newChangeEnv(t)
	cur, _ := e.browser(t, e.accountID)
	e.hasher.dummyErr, e.hasher.hashErr = app.ErrOverloaded, app.ErrOverloaded
	for name, p := range map[string]app.ReauthProof{
		"wrong password": proof("nope", totpValue(e.totpNow())),
		"missing factor": proof(mfaPassword),
		"right":          proof(mfaPassword, totpValue(e.totpNow())),
	} {
		if err := e.to(t, cur, p, newPassword); !errors.Is(err, app.ErrOverloaded) {
			t.Errorf("%s: %v, want ErrOverloaded", name, err)
		}
	}
	if e.hash(t, e.accountID) != "phc:"+mfaPassword {
		t.Error("the password changed")
	}
}

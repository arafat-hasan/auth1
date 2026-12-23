package app_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

const (
	replaceStartAction = "mfa.replace_start"
	replaceAction      = "mfa.replace"
	regenerateAction   = "mfa.recovery_codes"
	replacementTTL     = 10 * time.Minute
)

type myTOTPEnv struct {
	*reauthEnv
	mdeps app.MyTOTPDeps
	mopts app.MyTOTPOptions
	my    *app.MyTOTP
}

func newMyTOTPEnv(t *testing.T) *myTOTPEnv {
	t.Helper()
	e := &myTOTPEnv{reauthEnv: newReauthEnv(t)}
	e.mdeps = app.MyTOTPDeps{Reauth: e.reauth, UnitOfWork: e.uow, Accounts: e.accounts, Flows: e.flows, Factors: e.factors,
		Sessions: e.sessions, Outbox: e.enrolDep.Outbox,
		Notices: e.deps.Notices, MAC: e.mac, Audit: e.audit, Limits: e.deps.Limits, IDs: system.UUIDv7{}, Clock: e.clock,
		Rand: rand.Reader, Logger: e.deps.Logger}
	e.mopts = app.MyTOTPOptions{TOTP: e.enrolOpt, FlowTTL: replacementTTL}
	var err error
	if e.my, err = app.NewMyTOTP(e.mdeps, e.mopts); err != nil {
		t.Fatal(err)
	}
	return e
}

// replacement is a started replacement and its raw secret.
type replacement struct {
	app.TOTPReplacement
	raw []byte
}

// startReplacement starts a replacement with a TOTP code, then moves the clock to the next step,
// so that the new secret's code is after the last accepted one (I-19).
func (e *myTOTPEnv) startReplacement(t *testing.T, cur app.CurrentSession) replacement {
	t.Helper()
	r, err := e.my.StartReplacement(t.Context(), cur, proof(mfaPassword, totpValue(e.totpNow())), app.RequestMeta{IP: mfaIP})
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(30 * time.Second)
	return replacement{TOTPReplacement: r, raw: secretOf(t, r.Setup)}
}

func (e *myTOTPEnv) confirmWith(t *testing.T, cur app.CurrentSession, r replacement, code flow.Secret) error {
	t.Helper()
	return e.my.ConfirmReplacement(t.Context(), cur, app.ConfirmReplacement{FlowID: r.FlowID, Handle: r.Handle, Code: code,
		Meta: app.RequestMeta{IP: mfaIP}})
}

// verifies reports whether code passes as the account's second factor, rolling back.
func (e *myTOTPEnv) verifies(t *testing.T, v app.SecondFactorValue) bool {
	t.Helper()
	var ok bool
	err := e.uow.Do(t.Context(), func(ctx context.Context) error {
		a, err := e.repo.GetForUpdate(ctx, e.accountID)
		if err != nil {
			return err
		}
		if _, ok, err = e.factors.Verify(ctx, a, v); err != nil {
			return err
		}
		return errInjected
	})
	if err != errInjected { //nolint:errorlint // exactly the rollback
		t.Fatal(err)
	}
	return ok
}

// unused counts the account's unused recovery codes.
func (e *myTOTPEnv) unused(t *testing.T) int {
	t.Helper()
	return e.count(t, "SELECT count(*) FROM recovery_codes WHERE account_id = ? AND used_at IS NULL", e.accountID)
}

// TestReplaceTOTPKeepsOldUntilConfirmed: until the confirm commits only the old factor works;
// after it only the new one. The recovery codes stay; there is one notice and no event.
func TestReplaceTOTPKeepsOldUntilConfirmed(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	r := e.startReplacement(t, cur)
	if d := r.ExpiresAt.Sub(e.clock.Now()); d != replacementTTL-30*time.Second {
		t.Errorf("expires in %v, want %v after the start", d, replacementTTL)
	}
	if !strings.HasPrefix(r.Setup.URI, "otpauth://totp/Example:") {
		t.Errorf("URI does not name the issuer and label")
	}
	if !e.verifies(t, totpValue(e.totpNow())) || e.verifies(t, totpValue(e.code(r.raw, 0))) {
		t.Fatal("before the confirm the old factor must work and the new one not")
	}
	if n := len(e.notices(t, message.NoticeMFAChanged)); n != 0 {
		t.Errorf("%d notices before the confirm, want 0", n)
	}
	version := e.version(t, e.accountID)
	if err := e.confirmWith(t, cur, r, e.code(r.raw, 0)); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(30 * time.Second)
	if e.verifies(t, totpValue(e.totpNow())) || !e.verifies(t, totpValue(e.code(r.raw, 0))) {
		t.Error("after the confirm the new factor must work and the old one not")
	}
	if n := e.unused(t); n != len(mfaCodes) || !e.verifies(t, recoveryValue(mfaCodes[0])) {
		t.Errorf("%d recovery codes unused, want all %d kept", n, len(mfaCodes))
	}
	if v := e.version(t, e.accountID); v != version+1 {
		t.Errorf("version %d, want %d", v, version+1)
	}
	if n := e.count(t, "SELECT count(*) FROM outbox WHERE destination = 'event' AND subject = ?", e.accountID); n != 0 {
		t.Errorf("%d events, want none", n)
	}
	if got := e.notices(t, message.NoticeMFAChanged); len(got) != 1 || got[0]["change"] != "replaced" || got[0]["occurred_at"] == nil {
		t.Errorf("notices %v, want one (replaced)", got)
	}
	if n := e.count(t, "SELECT count(*) FROM flows WHERE id = ? AND completed_at IS NOT NULL AND pending_secret IS NULL", r.FlowID); n != 1 {
		t.Error("the flow is not completed with its secret erased (I-5)")
	}
	for _, action := range []string{replaceStartAction, replaceAction} {
		if a := e.audits(t, action); len(a) != 1 || a[0]["outcome"] != "success" || a[0]["flow_id"] != r.FlowID.String() {
			t.Errorf("%s audits %v, want one success naming the flow", action, a)
		}
	}
	checkDomainCode(t, "confirm again", e.confirmWith(t, cur, r, e.code(r.raw, 0)), domain.CodeChallengeClosed)
	if s := string(r.Handle) + "|" + r.Setup.Secret; strings.Contains(e.logs.String(), strings.Split(s, "|")[0]) ||
		strings.Contains(e.logs.String(), r.Setup.Secret) {
		t.Error("the handle or the secret is in the log")
	}
}

// TestReplaceTOTPSameStep: the new authenticator's code of the step the old code was accepted in
// is a wrong code (I-19); the next step's passes.
func TestReplaceTOTPSameStep(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	r := e.startReplacement(t, cur)
	e.clock.Set(e.clock.Now().Add(-30 * time.Second))
	de := domainError(t, "same step", e.confirmWith(t, cur, r, e.code(r.raw, 0)), domain.CodeCodeInvalid)
	if de.AttemptsLeft == nil || *de.AttemptsLeft != 4 {
		t.Errorf("attempts_left = %v, want 4", de.AttemptsLeft)
	}
	if n := e.failures(t, e.accountID); n != 1 {
		t.Errorf("factor_failures = %d, want 1", n)
	}
	e.clock.Advance(30 * time.Second)
	if err := e.confirmWith(t, cur, r, e.code(r.raw, 0)); err != nil {
		t.Errorf("next step: %v", err)
	}
}

// TestReplaceTOTPWrongCode: wrong codes count in the flow (L-10) and the account (L-11); the
// fifth closes the flow. The old factor is untouched.
func TestReplaceTOTPWrongCode(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	r := e.startReplacement(t, cur)
	version := e.version(t, e.accountID)
	for left := 4; left >= 1; left-- {
		de := domainError(t, "wrong code", e.confirmWith(t, cur, r, e.wrongCode(r.raw)), domain.CodeCodeInvalid)
		if de.AttemptsLeft == nil || *de.AttemptsLeft != left {
			t.Errorf("attempts_left = %v, want %d", de.AttemptsLeft, left)
		}
	}
	checkDomainCode(t, "fifth", e.confirmWith(t, cur, r, e.wrongCode(r.raw)), domain.CodeChallengeClosed)
	checkDomainCode(t, "right code after", e.confirmWith(t, cur, r, e.code(r.raw, 0)), domain.CodeChallengeClosed)
	if n := e.failures(t, e.accountID); n != 5 {
		t.Errorf("factor_failures = %d, want 5", n)
	}
	if v := e.version(t, e.accountID); v != version {
		t.Errorf("version %d, want %d", v, version)
	}
	if !e.verifies(t, totpValue(e.totpNow())) {
		t.Error("the old factor stopped working")
	}
	var codes []any
	for _, a := range e.audits(t, replaceAction) {
		if a["outcome"] != "failure" || (a["code"] == "CODE_INVALID" && a["flow_id"] != r.FlowID.String()) {
			t.Errorf("audit %v, want a failure naming the flow", a)
		}
		codes = append(codes, a["code"])
	}
	want := []any{"CODE_INVALID", "CODE_INVALID", "CODE_INVALID", "CODE_INVALID", "CHALLENGE_CLOSED", "CHALLENGE_CLOSED"}
	if diff := cmp.Diff(want, codes); diff != "" {
		t.Errorf("audited codes (-want +got):\n%s", diff)
	}
}

// TestReplaceTOTPFactorLimit: at L-11 the confirm is RATE_LIMITED without a try.
func TestReplaceTOTPFactorLimit(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	r := e.startReplacement(t, cur)
	e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", e.accountID)
	checkDomainCode(t, "at the limit", e.confirmWith(t, cur, r, e.code(r.raw, 0)), domain.CodeRateLimited)
	if _, _, _, attempts := e.flowState(t, r.FlowID); attempts != 0 {
		t.Errorf("%d attempts counted, want 0", attempts)
	}
}

// TestReplaceTOTPSecondStart: a second start replaces the first flow.
func TestReplaceTOTPSecondStart(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	first := e.startReplacement(t, cur)
	second := e.startReplacement(t, cur)
	if _, cancelled, reason, _ := e.flowState(t, first.FlowID); !cancelled || reason != "replaced" {
		t.Errorf("first flow: cancelled %t (%s), want replaced", cancelled, reason)
	}
	checkDomainCode(t, "first handle", e.confirmWith(t, cur, first, e.code(first.raw, 0)), domain.CodeChallengeClosed)
	if err := e.confirmWith(t, cur, second, e.code(second.raw, 0)); err != nil {
		t.Errorf("second: %v", err)
	}
}

// TestConfirmReplacementClosed: every flow that is not the account's open replacement is the same
// CHALLENGE_CLOSED (I-20), and none counts.
func TestConfirmReplacementClosed(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	stranger, _ := e.browser(t, e.plainID)
	r := e.startReplacement(t, cur)
	code := e.code(r.raw, 0)
	step := e.password(t, "web", "") // an open sign_in flow of the same account
	unknown, wrongHandle, signIn := r, r, r
	unknown.FlowID = uuid.New()
	wrongHandle.Handle = flow.Secret(strings.Repeat("A", 43))
	signIn.FlowID, signIn.Handle = step.FlowID, step.Handle

	want := domainError(t, "unknown id", e.confirmWith(t, cur, unknown, code), domain.CodeChallengeClosed)
	check := func(name string, err error) {
		t.Helper()
		if diff := cmp.Diff(want, domainError(t, name, err, domain.CodeChallengeClosed)); diff != "" {
			t.Errorf("%s answers differently:\n%s", name, diff)
		}
	}
	check("wrong handle", e.confirmWith(t, cur, wrongHandle, code))
	check("another account's session", e.confirmWith(t, stranger, r, code))
	check("a sign-in flow", e.confirmWith(t, cur, signIn, code))
	e.exec(t, "UPDATE flows SET expires_at = now() - interval '1 second' WHERE id = ?", r.FlowID)
	check("expired", e.confirmWith(t, cur, r, code))
	e.exec(t, "UPDATE flows SET expires_at = now() + interval '1 hour' WHERE id = ?", r.FlowID)
	e.exec(t, "DELETE FROM totp_factors WHERE account_id = ?", e.accountID)
	check("TOTP removed meanwhile", e.confirmWith(t, cur, r, code))
	if a, b := e.failures(t, e.accountID), e.failures(t, e.plainID); a != 0 || b != 0 {
		t.Errorf("factor_failures %d and %d, want 0", a, b)
	}
}

// TestConfirmReplacementSession: another live session of the account may confirm; a revoked one
// or a suspended account may not.
func TestConfirmReplacementSession(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	other := e.open(t, e.accountID, "native", nil)
	r := e.startReplacement(t, cur)
	e.exec(t, "UPDATE accounts SET status = 'suspended', status_reason = 'review' WHERE id = ?", e.accountID)
	checkDomainCode(t, "suspended", e.confirmWith(t, other, r, e.code(r.raw, 0)), domain.CodeAccountRestricted)
	e.exec(t, "UPDATE accounts SET status = 'active', status_reason = NULL WHERE id = ?", e.accountID)
	e.exec(t, "UPDATE sessions SET revoked_at = now(), revoke_reason = 'signed_out' WHERE id = ?", cur.SessionID)
	checkDomainCode(t, "revoked session", e.confirmWith(t, cur, r, e.code(r.raw, 0)), domain.CodeTokenInvalid)
	if err := e.confirmWith(t, other, r, e.code(r.raw, 0)); err != nil {
		t.Errorf("another session: %v", err)
	}
}

// TestRegenerateRecoveryCodes: the old codes end, ten new ones work, with a notice and no event;
// a recovery code may authorise it.
func TestRegenerateRecoveryCodes(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	codes, err := e.my.RegenerateRecoveryCodes(t.Context(), cur, proof(mfaPassword, recoveryValue(mfaCodes[0])), app.RequestMeta{IP: mfaIP})
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 10 || e.unused(t) != 10 {
		t.Fatalf("%d codes, %d stored unused; want 10", len(codes), e.unused(t))
	}
	for _, old := range mfaCodes {
		if e.verifies(t, recoveryValue(old)) {
			t.Error("an old code still works")
		}
	}
	for _, c := range codes {
		if !e.verifies(t, recoveryValue(c)) {
			t.Error("a new code does not work")
		}
		if strings.Contains(e.logs.String(), c) {
			t.Error("a recovery code is in the log")
		}
	}
	var changes []string
	for _, n := range e.notices(t, message.NoticeRecoveryCodes) {
		changes = append(changes, fmt.Sprint(n["change"], " ", n["remaining_codes"]))
	}
	if diff := cmp.Diff([]string{fmt.Sprint("used ", len(mfaCodes)-1), "regenerated 10"}, changes); diff != "" {
		t.Errorf("notices (-want +got):\n%s", diff)
	}
	if n := e.count(t, "SELECT count(*) FROM outbox WHERE destination = 'event' AND subject = ?", e.accountID); n != 0 {
		t.Errorf("%d events, want none", n)
	}
	if a := e.audits(t, regenerateAction); len(a) != 1 || a[0]["outcome"] != "success" || a[0]["second_factor"] != "recovery_code" {
		t.Errorf("audits %v, want one success", a)
	}
}

// TestMyTOTPNeedsSecondFactor is T-32 for the two operations.
func TestMyTOTPNeedsSecondFactor(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	_, err := e.my.StartReplacement(t.Context(), cur, proof(mfaPassword), app.RequestMeta{IP: mfaIP})
	checkDomainCode(t, "replacement", err, domain.CodeReauthenticationRequired)
	_, err = e.my.RegenerateRecoveryCodes(t.Context(), cur, proof(mfaPassword), app.RequestMeta{IP: mfaIP})
	checkDomainCode(t, "recovery codes", err, domain.CodeReauthenticationRequired)
	if n := e.failures(t, e.accountID); n != 2 {
		t.Errorf("factor_failures = %d, want 2", n)
	}
	if n := e.count(t, "SELECT count(*) FROM flows WHERE kind = 'totp_replacement'"); n != 0 || e.unused(t) != len(mfaCodes) {
		t.Errorf("%d flows, %d codes; a refused operation wrote", n, e.unused(t))
	}
}

// TestMFAStateInvalid: without a confirmed TOTP both operations are MFA_STATE_INVALID, before the
// password is verified; an unconfirmed factor is none.
func TestMFAStateInvalid(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, bucket := e.browser(t, e.plainID)
	for _, state := range []string{"no TOTP", "unconfirmed TOTP"} {
		for _, pw := range []string{mfaPassword, "nope"} {
			_, err := e.my.StartReplacement(t.Context(), cur, proof(pw), app.RequestMeta{IP: mfaIP})
			checkDomainCode(t, state+": replacement", err, domain.CodeMFAStateInvalid)
			_, err = e.my.RegenerateRecoveryCodes(t.Context(), cur, proof(pw), app.RequestMeta{IP: mfaIP})
			checkDomainCode(t, state+": recovery codes", err, domain.CodeMFAStateInvalid)
		}
		if ok, err := e.repo.StartTOTP(t.Context(), e.plainID, mfaSecret); err != nil || !ok {
			t.Fatalf("StartTOTP = %t, %v", ok, err)
		}
	}
	if e.hasher.runs() != 0 || e.bucketFailures(t, e.plainID, bucket) != 0 || e.failures(t, e.plainID) != 0 {
		t.Error("a refused state hashed or counted")
	}
	if n := e.count(t, "SELECT count(*) FROM recovery_codes WHERE account_id = ?", e.plainID); n != 0 {
		t.Errorf("%d recovery codes, want none", n)
	}
}

// TestMyTOTPOrigin: each operation refuses another client's Origin, writing nothing.
func TestMyTOTPOrigin(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	r := e.startReplacement(t, cur)
	bad := app.RequestMeta{IP: mfaIP, Origin: otherOrigin}
	p := proof(mfaPassword, totpValue(e.totpNow()))
	for action, call := range map[string]func() error{
		replaceStartAction: func() error { _, err := e.my.StartReplacement(t.Context(), cur, p, bad); return err },
		regenerateAction:   func() error { _, err := e.my.RegenerateRecoveryCodes(t.Context(), cur, p, bad); return err },
		replaceAction: func() error {
			return e.my.ConfirmReplacement(t.Context(), cur, app.ConfirmReplacement{FlowID: r.FlowID, Handle: r.Handle,
				Code: e.code(r.raw, 0), Meta: bad})
		},
	} {
		refusedOrigin(t, e.su, action, call)
	}
}

func TestNewMyTOTPRefuses(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	if _, err := app.NewMyTOTP(app.MyTOTPDeps{}, e.mopts); err == nil || !strings.Contains(err.Error(), "Reauth") {
		t.Errorf("no dependencies: %v", err)
	}
	for name, change := range map[string]func(*app.MyTOTPOptions){
		"no lifetime": func(o *app.MyTOTPOptions) { o.FlowTTL = 0 },
		"no issuer":   func(o *app.MyTOTPOptions) { o.TOTP.Issuer = "" },
		"no codes":    func(o *app.MyTOTPOptions) { o.TOTP.RecoveryCodes = 0 },
	} {
		o := e.mopts
		change(&o)
		if _, err := app.NewMyTOTP(e.mdeps, o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestMyTOTPPrints: neither a started replacement nor its confirmation prints a secret.
func TestMyTOTPPrints(t *testing.T) {
	t.Parallel()
	r := app.TOTPReplacement{FlowID: uuid.New(), Handle: flow.Secret("handle-value"), Setup: app.TOTPSetup{Secret: "SECRETVALUE", URI: "otpauth://SECRETVALUE"}}
	c := app.ConfirmReplacement{Handle: flow.Secret("handle-value"), Code: flow.Secret("123456")}
	for _, v := range []any{r, c, app.RecoveryCodes{"SECRETVALUE"}} {
		j, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"handle-value", "SECRETVALUE", "123456"} {
			if out := printed(v) + string(j); strings.Contains(out, s) {
				t.Errorf("%T prints a secret: %s", v, out)
			}
		}
	}
}

// TestConfirmReplacementVerifyIPLimit: each confirm is one L-12 hit; past the limit it is refused
// without a try or an audit entry, and the flow stays open.
func TestConfirmReplacementVerifyIPLimit(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	r := e.startReplacement(t, cur)
	key := app.IPKey(mfaIP)
	hits := e.limiter.Hits(app.RuleVerifyIP, key)
	checkDomainCode(t, "wrong code", e.confirmWith(t, cur, r, e.wrongCode(r.raw)), domain.CodeCodeInvalid)
	if n := e.limiter.Hits(app.RuleVerifyIP, key) - hits; n != 1 {
		t.Errorf("%d L-12 hits, want 1", n)
	}
	e.exhaust(t, app.RuleVerifyIP)
	before, audits := tables(t, e.su), len(e.audits(t, replaceAction))
	checkDomainCode(t, "past L-12", e.confirmWith(t, cur, r, e.code(r.raw, 0)), domain.CodeRateLimited)
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" || len(e.audits(t, replaceAction)) != audits {
		t.Errorf("a per-IP refusal was audited or wrote (-before +after):\n%s", diff)
	}
}

// TestConfirmReplacementUnderLock: a suspension or an L-11 limit that lands after the unlocked
// checks still refuses, trying no code.
func TestConfirmReplacementUnderLock(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		set  string
		code domain.Code
	}{
		{"UPDATE accounts SET status = 'suspended', status_reason = 'review' WHERE id = ?", domain.CodeAccountRestricted},
		{"UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", domain.CodeRateLimited},
	} {
		e := newMyTOTPEnv(t)
		cur, _ := e.browser(t, e.accountID)
		r := e.startReplacement(t, cur)
		d := e.mdeps
		var before map[string]string
		d.UnitOfWork = hookUoW{UnitOfWork: d.UnitOfWork, before: func() { e.exec(t, tc.set, e.accountID); before = tables(t, e.su) }}
		var err error
		if e.my, err = app.NewMyTOTP(d, e.mopts); err != nil {
			t.Fatal(err)
		}
		checkDomainCode(t, string(tc.code), e.confirmWith(t, cur, r, e.code(r.raw, 0)), tc.code)
		if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
			t.Errorf("%s wrote (-before +after):\n%s", tc.code, diff)
		}
	}
}

// TestMyTOTPRollsBack: when the notice or the audit entry cannot be written, neither the factor
// nor the codes change, and the open flow can still be confirmed.
func TestMyTOTPRollsBack(t *testing.T) {
	t.Parallel()
	for name, fault := range map[string][2]string{
		"notice": {"outbox", "destination <> 'delivery'"},
		"audit":  {"auth_audit", "outcome <> 'success'"},
	} {
		e := newMyTOTPEnv(t)
		cur, _ := e.browser(t, e.accountID)
		r := e.startReplacement(t, cur)
		e.exec(t, "ALTER TABLE "+fault[0]+" ADD CONSTRAINT broken CHECK ("+fault[1]+") NOT VALID")
		before := tables(t, e.su)
		if err := e.confirmWith(t, cur, r, e.code(r.raw, 0)); err == nil {
			t.Errorf("%s: the confirm succeeded", name)
		}
		if codes, err := e.my.RegenerateRecoveryCodes(t.Context(), cur, proof(mfaPassword, totpValue(e.totpNow())),
			app.RequestMeta{IP: mfaIP}); err == nil || codes != nil {
			t.Errorf("%s: the regeneration answered %v, %v", name, codes, err)
		}
		if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
			t.Errorf("%s: a failed operation wrote (-before +after):\n%s", name, diff)
		}
		e.exec(t, "ALTER TABLE "+fault[0]+" DROP CONSTRAINT broken")
		if err := e.confirmWith(t, cur, r, e.code(r.raw, 0)); err != nil {
			t.Errorf("%s: confirm once it works again: %v", name, err)
		}
	}
}

// TestMyTOTPNoticeSkipped: an account no notice can reach gets its change, and the audit says that
// nobody was told.
func TestMyTOTPNoticeSkipped(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.accountID)
	e.exec(t, "UPDATE identifiers SET verified_at = NULL WHERE account_id = ?", e.accountID)
	r := e.startReplacement(t, cur)
	if err := e.confirmWith(t, cur, r, e.code(r.raw, 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.my.RegenerateRecoveryCodes(t.Context(), cur, proof(mfaPassword, recoveryValue(mfaCodes[0])), app.RequestMeta{IP: mfaIP}); err != nil {
		t.Fatal(err)
	}
	plain, _ := e.browser(t, e.plainID)
	e.exec(t, "UPDATE identifiers SET verified_at = NULL WHERE account_id = ?", e.plainID)
	_, raw := e.enable(t, plain)
	if _, err := e.confirmEnable(t, plain, e.code(raw, 0)); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{replaceAction, regenerateAction, enrolAction} {
		if a := e.last(t, action); a["outcome"] != "success" || a["notice_skipped"] != string(app.NoticeNoRecipient) {
			t.Errorf("%s audit %v, want notice_skipped", action, a)
		}
	}
}

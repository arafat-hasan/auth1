package app_test

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/mfa"
)

const (
	enrolStartAction = "mfa.enrol_start"
	enrolAction      = "mfa.enrol"
)

// enable starts self-service enrolment of cur's account with the password, and returns the setup
// with its raw secret.
func (e *myTOTPEnv) enable(t *testing.T, cur app.CurrentSession) (app.TOTPSetup, []byte) {
	t.Helper()
	s, err := e.my.Enable(t.Context(), cur, proof(mfaPassword), app.RequestMeta{IP: mfaIP})
	if err != nil {
		t.Fatal(err)
	}
	return s, secretOf(t, s)
}

func (e *myTOTPEnv) confirmEnable(t *testing.T, cur app.CurrentSession, code flow.Secret) (app.RecoveryCodes, error) {
	t.Helper()
	return e.my.ConfirmEnable(t.Context(), cur, app.ConfirmTOTP{Code: code, Meta: app.RequestMeta{IP: mfaIP}})
}

// noLeak fails when one of the secrets is in the log, an audit entry's details or an outbox body
// (G-6). The other columns are ids and times, whose digits could equal a code by chance.
func (e *myTOTPEnv) noLeak(t *testing.T, secrets ...string) {
	t.Helper()
	var stored string
	if err := e.su.QueryRowContext(t.Context(), `SELECT coalesce((SELECT string_agg(details::text, ' ') FROM auth_audit), '') ||
		coalesce((SELECT string_agg(body::text, ' ') FROM outbox), '')`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	for i, s := range secrets {
		if s == "" || strings.Contains(e.logs.String(), s) || strings.Contains(stored, s) {
			t.Errorf("secret %d is empty, or in the log, an audit entry's details or an outbox body", i)
		}
	}
}

// live reports whether the session is not revoked.
func (e *myTOTPEnv) live(t *testing.T, cur app.CurrentSession) bool {
	t.Helper()
	return e.count(t, "SELECT count(*) FROM sessions WHERE id = ? AND revoked_at IS NULL", cur.SessionID) == 1
}

// TestEnableTOTP is the first half of T-37: the first code confirms the factor at its step, and
// the recovery codes are answered once and stored as MACs. No session is revoked or changed.
func TestEnableTOTP(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, bucket := e.browser(t, e.plainID)
	other := e.open(t, e.plainID, "native", nil)
	e.exec(t, "INSERT INTO sign_in_throttles (account_id, bucket, failures, updated_at) VALUES (?, ?, 2, now())", e.plainID, string(bucket))
	setup, raw := e.enable(t, cur)
	if len(setup.Secret) != 32 || !strings.HasPrefix(setup.URI, "otpauth://totp/Example:") {
		t.Errorf("secret of %d characters, or a URI without the issuer and label", len(setup.Secret))
	}
	if n := e.bucketFailures(t, e.plainID, bucket); n != 0 {
		t.Errorf("%d failures left in the bucket, want it reset", n)
	}
	if row, ok := e.factorRow(t, e.plainID); !ok || row.Confirmed || bytes.Contains(row.Sealed, raw) {
		t.Fatalf("after the start: factor %t, confirmed %t, or its secret in clear", ok, row.Confirmed)
	}
	if n := len(e.notices(t, message.NoticeMFAChanged)) + len(e.events(t, e.plainID, app.EventMFAEnrolled)); n != 0 {
		t.Errorf("the start told of %d changes", n)
	}

	code := e.code(raw, 0)
	codes, err := e.confirmEnable(t, cur, code)
	if err != nil {
		t.Fatal(err)
	}
	if row, _ := e.factorRow(t, e.plainID); !row.Confirmed || row.LastStep == nil || *row.LastStep != mfa.Step(e.clock.Now()) {
		t.Errorf("factor %+v, want it confirmed at the code's step", row)
	}
	e.checkCodes(t, codes)
	if evs := e.events(t, e.plainID, app.EventMFAEnrolled); len(evs) != 1 || evs[0].Data["via"] != "self_service" ||
		evs[0].Data["account_id"] != e.plainID.String() {
		t.Errorf("events %+v, want one via self_service", evs)
	}
	if n := e.notices(t, message.NoticeMFAChanged); len(n) != 1 || n[0]["change"] != "enrolled" || n[0]["occurred_at"] == nil {
		t.Errorf("notices %v, want one (enrolled)", n)
	}
	if a := e.audits(t, enrolStartAction); len(a) != 1 || a[0]["outcome"] != "success" {
		t.Errorf("start audits %v", a)
	}
	if a := e.audits(t, enrolAction); len(a) != 1 || a[0]["outcome"] != "success" || a[0]["via"] != "self_service" {
		t.Errorf("confirm audits %v", a)
	}
	if !e.live(t, cur) || !e.live(t, other) {
		t.Error("enabling revoked a session")
	}
	if s := e.session(t, cur.SessionID); !slices.Equal(s.AMR, []string{"pwd"}) {
		t.Errorf("amr %v, want it unchanged", s.AMR)
	}
	e.noLeak(t, append([]string{setup.Secret, setup.URI, string(code)}, codes...)...)
}

// checkCodes fails unless codes are ten and exactly the account plainID's stored ones.
func (e *myTOTPEnv) checkCodes(t *testing.T, codes []string) {
	t.Helper()
	macs := e.recoveryMACs(t)
	if len(codes) != 10 || len(macs) != 10 {
		t.Fatalf("%d codes answered, %d stored; want 10", len(codes), len(macs))
	}
	for _, c := range codes {
		n, ok := mfa.NormaliseRecoveryCode([]byte(c))
		want := e.mac.RecoveryCode(e.plainID, n)
		if !shownCode.MatchString(c) || !ok || !slices.ContainsFunc(macs, func(m []byte) bool { return bytes.Equal(m, want) }) {
			t.Error("a code is not shown as XXXXX-XXXXX or has no stored MAC")
		}
	}
}

// TestEnableTOTPNextSignIn: after enabling, a sign-in on every client asks for the second factor;
// the confirming code is used (I-19), the next step's passes.
func TestEnableTOTPNextSignIn(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.plainID)
	_, raw := e.enable(t, cur)
	code := e.code(raw, 0)
	if _, err := e.confirmEnable(t, cur, code); err != nil {
		t.Fatal(err)
	}
	for _, client := range []string{"web", "secure"} {
		res := e.signInPlain(t, client)
		if res.Step == nil || res.Step.Code != app.StepMFARequired {
			t.Fatalf("%s: %v, want MFA_REQUIRED", client, res)
		}
		_, err := e.second(t, res.Step.Handle, totpValue(code))
		checkDomainCode(t, client+": the confirming code", err, domain.CodeCodeInvalid)
	}
	res := e.signInPlain(t, "web")
	if _, err := e.second(t, res.Step.Handle, totpValue(e.code(raw, 1))); err != nil {
		t.Errorf("the next step's code: %v", err)
	}
}

// signInPlain signs plainID in on client with the password.
func (e *myTOTPEnv) signInPlain(t *testing.T, client string) app.SignInResult {
	t.Helper()
	res, err := e.signIn.Password(t.Context(), app.SignInPassword{ClientID: client, Type: "email", Value: enrolEmail,
		Password: flow.Secret(mfaPassword), IP: mfaIP})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// TestEnableTOTPAlreadyOn: with TOTP on, both steps are MFA_STATE_INVALID; the start before the
// password is verified, so that it costs its owner no failure. Also when TOTP is confirmed between
// the password and the lock.
func TestEnableTOTPAlreadyOn(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, bucket := e.browser(t, e.accountID)
	before := tables(t, e.su)
	for _, p := range []app.ReauthProof{proof(mfaPassword), proof("nope"), proof(mfaPassword, totpValue(e.totpNow()))} {
		_, err := e.my.Enable(t.Context(), cur, p, app.RequestMeta{IP: mfaIP})
		checkDomainCode(t, "start", err, domain.CodeMFAStateInvalid)
	}
	_, err := e.confirmEnable(t, cur, e.totpNow())
	checkDomainCode(t, "confirm", err, domain.CodeMFAStateInvalid)
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a refusal wrote (-before +after):\n%s", diff)
	}
	if e.hasher.runs() != 0 || e.bucketFailures(t, e.accountID, bucket) != 0 || e.failures(t, e.accountID) != 0 {
		t.Error("a refused state hashed or counted")
	}
	if a := e.last(t, enrolStartAction); a["code"] != string(domain.CodeMFAStateInvalid) {
		t.Errorf("audit %v", a)
	}

	plain, _ := e.browser(t, e.plainID)
	_, raw := e.enable(t, plain)
	e.hasher.onVerify = func() {
		e.hasher.onVerify = nil
		if _, err := e.confirmEnable(t, plain, e.code(raw, 0)); err != nil {
			t.Error(err)
		}
	}
	_, err = e.my.Enable(t.Context(), plain, proof(mfaPassword), app.RequestMeta{IP: mfaIP})
	checkDomainCode(t, "confirmed meanwhile", err, domain.CodeMFAStateInvalid)
	if row, _ := e.factorRow(t, e.plainID); !row.Confirmed || e.failures(t, e.plainID) != 0 {
		t.Error("the confirmed factor changed, or a failure was counted")
	}
}

// TestEnableTOTPReauthentication: a wrong password starts nothing and counts in the bucket; so do
// a restricted account and another client's Origin start nothing.
func TestEnableTOTPReauthentication(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, bucket := e.browser(t, e.plainID)
	_, err := e.my.Enable(t.Context(), cur, proof("nope"), app.RequestMeta{IP: mfaIP})
	checkDomainCode(t, "wrong password", err, domain.CodeReauthenticationRequired)
	if n := e.bucketFailures(t, e.plainID, bucket); n != 1 {
		t.Errorf("%d failures in the bucket, want 1", n)
	}
	refusedOrigin(t, e.su, enrolStartAction, func() error {
		_, err := e.my.Enable(t.Context(), cur, proof(mfaPassword), app.RequestMeta{IP: mfaIP, Origin: otherOrigin})
		return err
	})
	e.exec(t, "UPDATE accounts SET status = 'suspended', status_reason = 'review' WHERE id = ?", e.plainID)
	_, err = e.my.Enable(t.Context(), cur, proof(mfaPassword), app.RequestMeta{IP: mfaIP})
	checkDomainCode(t, "suspended", err, domain.CodeAccountRestricted)
	if _, ok := e.factorRow(t, e.plainID); ok {
		t.Error("a refused start stored a secret")
	}
}

// TestEnableTOTPAgain: a second start replaces the secret, whose codes alone then pass.
func TestEnableTOTPAgain(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.plainID)
	_, first := e.enable(t, cur)
	_, second := e.enable(t, cur)
	_, err := e.confirmEnable(t, cur, e.code(first, 0))
	checkDomainCode(t, "the first secret's code", err, domain.CodeCodeInvalid)
	if _, err := e.confirmEnable(t, cur, e.code(second, 0)); err != nil {
		t.Errorf("the second secret's code: %v", err)
	}
}

// TestConfirmEnableNothingToConfirm: before a start, and once the secret is older than
// mfa.replacement_flow_ttl, there is nothing to verify against: CHALLENGE_CLOSED, not counted.
// The age is the database's, whatever the instance's clock says.
func TestConfirmEnableNothingToConfirm(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.plainID)
	_, err := e.confirmEnable(t, cur, flow.Secret("123456"))
	checkDomainCode(t, "not started", err, domain.CodeChallengeClosed)
	_, raw := e.enable(t, cur)
	startedAgo := func(d time.Duration) {
		e.exec(t, "UPDATE totp_factors SET created_at = now() - ? * interval '1 microsecond' WHERE account_id = ?", d.Microseconds(), e.plainID)
	}
	startedAgo(replacementTTL)
	_, err = e.confirmEnable(t, cur, e.code(raw, 0))
	checkDomainCode(t, "started too long ago", err, domain.CodeChallengeClosed)
	if row, _ := e.factorRow(t, e.plainID); row.Confirmed || e.failures(t, e.plainID) != 0 {
		t.Error("the old secret was confirmed, or a failure counted")
	}
	if a := e.last(t, enrolAction); a["code"] != string(domain.CodeChallengeClosed) || a["via"] != "self_service" {
		t.Errorf("audit %v", a)
	}
	e.clock.Advance(2 * replacementTTL) // this instance's clock is ahead of the database's
	startedAgo(replacementTTL - time.Minute)
	if _, err := e.confirmEnable(t, cur, e.code(raw, 0)); err != nil {
		t.Errorf("within the lifetime: %v", err)
	}
}

// TestEnableTOTPAgainAfterExpiry: a start after an abandoned one has the whole lifetime again.
func TestEnableTOTPAgainAfterExpiry(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.plainID)
	e.enable(t, cur)
	e.exec(t, "UPDATE totp_factors SET created_at = now() - interval '1 day' WHERE account_id = ?", e.plainID)
	_, raw := e.enable(t, cur)
	if _, err := e.confirmEnable(t, cur, e.code(raw, 0)); err != nil {
		t.Errorf("confirm the new start: %v", err)
	}
}

// TestConfirmEnableSession: another live session of the account may confirm; a revoked one, a
// suspended account's and another client's Origin may not.
func TestConfirmEnableSession(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.plainID)
	other := e.open(t, e.plainID, "native", nil)
	_, raw := e.enable(t, cur)
	refusedOrigin(t, e.su, enrolAction, func() error {
		_, err := e.my.ConfirmEnable(t.Context(), cur, app.ConfirmTOTP{Code: e.code(raw, 0), Meta: app.RequestMeta{IP: mfaIP, Origin: otherOrigin}})
		return err
	})
	e.exec(t, "UPDATE accounts SET status = 'suspended', status_reason = 'review' WHERE id = ?", e.plainID)
	_, err := e.confirmEnable(t, cur, e.code(raw, 0))
	checkDomainCode(t, "suspended", err, domain.CodeAccountRestricted)
	e.exec(t, "UPDATE accounts SET status = 'active', status_reason = NULL WHERE id = ?", e.plainID)
	e.exec(t, "UPDATE sessions SET revoked_at = now(), revoke_reason = 'signed_out' WHERE id = ?", cur.SessionID)
	_, err = e.confirmEnable(t, cur, e.code(raw, 0))
	checkDomainCode(t, "revoked session", err, domain.CodeTokenInvalid)
	if _, err := e.confirmEnable(t, other, e.code(raw, 0)); err != nil {
		t.Errorf("another session: %v", err)
	}
}

// TestConfirmEnableWrongCode: a wrong code counts in the account alone (L-11), names no attempts
// left, and writes nothing else; at the limit the right code is refused untried. Each call is one
// L-12 hit, and past L-12 the refusal is not audited.
func TestConfirmEnableWrongCode(t *testing.T) {
	t.Parallel()
	e := newMyTOTPEnv(t)
	cur, _ := e.browser(t, e.plainID)
	_, raw := e.enable(t, cur)
	version, hits := e.version(t, e.plainID), e.limiter.Hits(app.RuleVerifyIP, app.IPKey(mfaIP))
	_, err := e.confirmEnable(t, cur, e.wrongCode(raw))
	if de := domainError(t, "wrong code", err, domain.CodeCodeInvalid); de.AttemptsLeft != nil {
		t.Errorf("attempts_left %d, want none without a flow", *de.AttemptsLeft)
	}
	if n := e.limiter.Hits(app.RuleVerifyIP, app.IPKey(mfaIP)) - hits; n != 1 {
		t.Errorf("%d L-12 hits, want 1", n)
	}
	row, _ := e.factorRow(t, e.plainID)
	if n := e.failures(t, e.plainID); n != 1 || row.Confirmed || len(e.recoveryMACs(t)) != 0 || e.version(t, e.plainID) != version {
		t.Errorf("factor_failures %d, want 1; or the wrong code wrote", n)
	}
	if n := len(e.events(t, e.plainID, app.EventMFAEnrolled)) + len(e.notices(t, message.NoticeMFAChanged)); n != 0 {
		t.Errorf("a wrong code told of %d changes", n)
	}
	e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", e.plainID)
	_, err = e.confirmEnable(t, cur, e.code(raw, 0))
	checkDomainCode(t, "at L-11", err, domain.CodeRateLimited)
	e.exec(t, "UPDATE accounts SET factor_failures = 0, factor_failures_since = NULL WHERE id = ?", e.plainID)
	audits := len(e.audits(t, enrolAction))
	e.exhaust(t, app.RuleVerifyIP)
	_, err = e.confirmEnable(t, cur, e.code(raw, 0))
	checkDomainCode(t, "past L-12", err, domain.CodeRateLimited)
	if len(e.audits(t, enrolAction)) != audits {
		t.Error("a per-IP refusal was audited")
	}
}

// TestConfirmEnableUnderLock: a suspension or an L-11 limit that lands after the unlocked checks
// still refuses, and a confirmation whose notice, event or audit cannot be written leaves nothing.
func TestConfirmEnableUnderLock(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		set  string
		code domain.Code // empty: a failure
	}{
		"suspended": {"UPDATE accounts SET status = 'suspended', status_reason = 'review' WHERE id = ACCOUNT", domain.CodeAccountRestricted},
		"limit":     {"UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ACCOUNT", domain.CodeRateLimited},
		"notice":    {"ALTER TABLE outbox ADD CONSTRAINT broken CHECK (destination <> 'delivery') NOT VALID", ""},
		"event":     {"ALTER TABLE outbox ADD CONSTRAINT broken CHECK (destination <> 'event') NOT VALID", ""},
		"audit":     {"ALTER TABLE auth_audit ADD CONSTRAINT broken CHECK (outcome <> 'success') NOT VALID", ""},
	} {
		e := newMyTOTPEnv(t)
		cur, _ := e.browser(t, e.plainID)
		_, raw := e.enable(t, cur)
		set := strings.Replace(tc.set, "ACCOUNT", "'"+e.plainID.String()+"'", 1)
		d := e.mdeps
		var before map[string]string
		d.UnitOfWork = hookUoW{UnitOfWork: d.UnitOfWork, before: func() { e.exec(t, set); before = tables(t, e.su) }}
		var err error
		if e.my, err = app.NewMyTOTP(d, e.mopts); err != nil {
			t.Fatal(err)
		}
		codes, err := e.confirmEnable(t, cur, e.code(raw, 0))
		if tc.code != "" {
			checkDomainCode(t, name, err, tc.code)
		} else if err == nil {
			t.Errorf("%s: confirmed", name)
		}
		if diff := cmp.Diff(before, tables(t, e.su)); diff != "" || codes != nil {
			t.Errorf("%s answered codes %t or wrote (-before +after):\n%s", name, codes != nil, diff)
		}
	}
}

// TestEnableRacesForcedEnrolment: a self-service enrolment and a forced one share the account's
// unconfirmed factor. The later start's secret counts, the overwritten one's code is a wrong code,
// and of two confirmations at once exactly one passes, whose recovery codes are the valid ones.
func TestEnableRacesForcedEnrolment(t *testing.T) {
	t.Parallel()
	for _, forcedLast := range []bool{true, false} {
		t.Run(fmt.Sprintf("forced start last %t", forcedLast), func(t *testing.T) {
			t.Parallel()
			e := newMyTOTPEnv(t)
			cur, _ := e.browser(t, e.plainID)
			var raw []byte
			var forced enrolled
			if forcedLast {
				_, old := e.enable(t, cur)
				forced = e.started(t)
				raw = forced.raw
				_, err := e.confirmEnable(t, cur, e.code(old, 0))
				checkDomainCode(t, "self-service with its overwritten secret", err, domain.CodeCodeInvalid)
			} else {
				forced = e.started(t)
				_, raw = e.enable(t, cur)
				_, err := e.confirm(t, forced.step.Handle, e.code(forced.raw, 0))
				checkDomainCode(t, "forced with its overwritten secret", err, domain.CodeCodeInvalid)
			}
			var (
				wg                sync.WaitGroup
				selfCodes         app.RecoveryCodes
				forcedOut         app.Enrolled
				selfErr, forceErr error
			)
			wg.Go(func() { selfCodes, selfErr = e.confirmEnable(t, cur, e.code(raw, 0)) })
			wg.Go(func() { forcedOut, forceErr = e.confirm(t, forced.step.Handle, e.code(raw, 0)) })
			wg.Wait()
			switch {
			case selfErr == nil:
				checkDomainCode(t, "the forced one after", forceErr, domain.CodeChallengeClosed)
				e.checkCodes(t, selfCodes)
			case forceErr == nil:
				checkDomainCode(t, "the self-service one after", selfErr, domain.CodeMFAStateInvalid)
				e.checkCodes(t, forcedOut.RecoveryCodes)
			default:
				t.Fatalf("neither confirmed: %v, %v", selfErr, forceErr)
			}
			if n := len(e.events(t, e.plainID, app.EventMFAEnrolled)); n != 1 || e.failures(t, e.plainID) != 1 {
				t.Errorf("%d events, %d failures; want 1 and 1", n, e.failures(t, e.plainID))
			}
		})
	}
}

// TestConfirmTOTPPrints: the command prints without its code.
func TestConfirmTOTPPrints(t *testing.T) {
	t.Parallel()
	if out := printed(app.ConfirmTOTP{Code: flow.Secret("123456")}); strings.Contains(out, "123456") {
		t.Errorf("prints its code: %s", out)
	}
}

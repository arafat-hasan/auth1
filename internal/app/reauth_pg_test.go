package app_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/mfa"
)

// mustRun fails the test unless the reauthentication passes and the operation runs.
func (e *reauthEnv) mustRun(t *testing.T, what string, cur app.CurrentSession, p app.ReauthProof) {
	t.Helper()
	if ran, err := e.run(t, cur, p); err != nil || !ran {
		t.Fatalf("%s: ran %t, %v; want the operation to run", what, ran, err)
	}
}

// refused fails the test unless the reauthentication is refused with code before the operation.
func (e *reauthEnv) refused(t *testing.T, what string, cur app.CurrentSession, p app.ReauthProof, code domain.Code) {
	t.Helper()
	_ = e.refusal(t, what, cur, p, code)
}

// refusal is refused, returning the refusal.
func (e *reauthEnv) refusal(t *testing.T, what string, cur app.CurrentSession, p app.ReauthProof, code domain.Code) *domain.Error {
	t.Helper()
	ran, err := e.run(t, cur, p)
	if ran {
		t.Fatalf("%s: the operation ran", what)
	}
	return domainError(t, what, err, code)
}

// TestReauthPasswordOnly: an account without TOTP needs its password alone (T-32), and a second
// factor it sends is ignored.
func TestReauthPasswordOnly(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.plainID)
	e.mustRun(t, "password", cur, proof(mfaPassword))
	e.mustRun(t, "with an unneeded factor", cur, proof(mfaPassword, totpValue(flow.Secret("000000"))))
	if n := e.failures(t, e.plainID); n != 0 {
		t.Errorf("factor_failures = %d, want 0", n)
	}
	got := e.audits(t, testAction)
	want := map[string]any{"outcome": "success", "bucket": "device", "second_factor": "none"}
	if len(got) != 2 || cmp.Diff(want, got[0]) != "" {
		t.Errorf("audits %v, want two of %v", got, want)
	}
}

// TestReauthNeedsSecondFactor is T-32 for the component: with a confirmed TOTP the password alone
// is refused and counts as a second-factor failure; a TOTP code or a recovery code passes.
func TestReauthNeedsSecondFactor(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.accountID)
	e.refused(t, "no factor", cur, proof(mfaPassword), domain.CodeReauthenticationRequired)
	if n := e.failures(t, e.accountID); n != 1 {
		t.Errorf("factor_failures = %d, want 1", n)
	}
	e.mustRun(t, "totp", cur, proof(mfaPassword, totpValue(e.totpNow())))
	e.mustRun(t, "recovery code", cur, proof(mfaPassword, recoveryValue(mfaCodes[0])))
	e.refused(t, "used recovery code", cur, proof(mfaPassword, recoveryValue(mfaCodes[0])), domain.CodeReauthenticationRequired)
	if got := e.notices(t, message.NoticeRecoveryCodes); len(got) != 1 || got[0]["change"] != "used" {
		t.Errorf("recovery-code notices %v, want one (used)", got)
	}
	var kinds []any
	for _, a := range e.audits(t, testAction) {
		if a["outcome"] == "success" {
			kinds = append(kinds, a["second_factor"])
		}
	}
	if diff := cmp.Diff([]any{"totp", "recovery_code"}, kinds); diff != "" {
		t.Errorf("audited factors (-want +got):\n%s", diff)
	}
}

// TestReauthSameAnswer: whichever part failed, the answer is the same; only the audit's failed
// detail says which, and neither it nor the log holds a value (G-6).
func TestReauthSameAnswer(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.accountID)
	used := e.totpNow()
	e.mustRun(t, "first use", cur, proof(mfaPassword, totpValue(used)))
	const wrongPassword = "not the password"
	wrong := e.wrongTOTP()
	want := e.refusal(t, "wrong password", cur, proof(wrongPassword, totpValue(totpAt(mfa.Step(e.clock.Now())+1))), domain.CodeReauthenticationRequired)
	for name, p := range map[string]app.ReauthProof{
		"missing factor": proof(mfaPassword),
		"wrong factor":   proof(mfaPassword, totpValue(wrong)),
		"replayed code":  proof(mfaPassword, totpValue(used)),
		"both wrong":     proof(wrongPassword, totpValue(wrong)),
	} {
		if diff := cmp.Diff(want, e.refusal(t, name, cur, p, domain.CodeReauthenticationRequired)); diff != "" {
			t.Errorf("%s answers differently (-wrong password +%s):\n%s", name, name, diff)
		}
	}
	failed := map[any]int{}
	for _, a := range e.audits(t, testAction) {
		if a["outcome"] == "failure" {
			failed[a["failed"]]++
			if a["code"] != "REAUTHENTICATION_REQUIRED" {
				t.Errorf("audit %v, want the code", a)
			}
		}
	}
	if diff := cmp.Diff(map[any]int{"password": 2, "second_factor_missing": 1, "second_factor": 2}, failed); diff != "" {
		t.Errorf("audited failures (-want +got):\n%s", diff)
	}
	var trail string
	if err := e.su.QueryRowContext(t.Context(), "SELECT string_agg(a::text, ' ') FROM auth_audit a WHERE action = ?", testAction).Scan(&trail); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{wrongPassword, mfaPassword, string(wrong), string(used)} {
		if strings.Contains(e.logs.String(), v) || strings.Contains(trail, `"`+v) {
			t.Errorf("a presented value is in the log or the audit")
		}
	}
}

// TestReauthWrongPasswordThrottled: wrong passwords count in the bucket of the session's device
// (TDD-07 §4), which then delays before any hash runs; another bucket's delay does not.
func TestReauthWrongPasswordThrottled(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, bucket := e.browser(t, e.plainID)
	native := e.open(t, e.plainID, "native", nil)
	version := e.version(t, e.plainID)
	for range 5 {
		e.refused(t, "wrong password", cur, proof("nope"), domain.CodeReauthenticationRequired)
	}
	if n, u := e.bucketFailures(t, e.plainID, bucket), e.bucketFailures(t, e.plainID, account.UntrustedBucket); n != 5 || u != 0 {
		t.Fatalf("failures: device %d, untrusted %d; want 5 and 0", n, u)
	}
	if v := e.version(t, e.plainID); v != version {
		t.Errorf("version %d after failures, want %d", v, version)
	}
	runs := e.hasher.runs()
	if de := e.refusal(t, "delayed", cur, proof(mfaPassword), domain.CodeSignInDelayed); de.RetryAfter <= 0 {
		t.Errorf("RetryAfter = %v, want above 0", de.RetryAfter)
	}
	if n := e.hasher.runs() - runs; n != 0 {
		t.Errorf("a delayed bucket ran %d hashes, want 0", n)
	}
	for range 5 {
		e.refused(t, "native wrong password", native, proof("nope"), domain.CodeReauthenticationRequired)
	}
	if n := e.bucketFailures(t, e.plainID, account.UntrustedBucket); n != 5 {
		t.Errorf("untrusted failures %d, want 5", n)
	}
	other, _ := e.browser(t, e.plainID)
	e.mustRun(t, "another device while two buckets are delayed", other, proof(mfaPassword))
}

// TestReauthResets: a full success clears the bucket it used, never factor_failures; a right
// password with a wrong factor clears nothing.
func TestReauthResets(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, bucket := e.browser(t, e.accountID)
	e.refused(t, "wrong password", cur, proof("nope"), domain.CodeReauthenticationRequired)
	e.refused(t, "wrong factor", cur, proof(mfaPassword, totpValue(e.wrongTOTP())), domain.CodeReauthenticationRequired)
	if b, f := e.bucketFailures(t, e.accountID, bucket), e.failures(t, e.accountID); b != 1 || f != 1 {
		t.Fatalf("bucket %d, factor %d; want 1 and 1", b, f)
	}
	e.mustRun(t, "success", cur, proof(mfaPassword, totpValue(e.totpNow())))
	if b, f := e.bucketFailures(t, e.accountID, bucket), e.failures(t, e.accountID); b != 0 || f != 1 {
		t.Errorf("after a success: bucket %d, factor %d; want 0 and 1", b, f)
	}
}

// TestReauthFactorLimit: ten second-factor failures answer REAUTHENTICATION_REQUIRED (L-11);
// then a right and a wrong password alike are RATE_LIMITED, before any hash.
func TestReauthFactorLimit(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.accountID)
	for range 10 {
		e.refused(t, "wrong factor", cur, proof(mfaPassword, totpValue(e.wrongTOTP())), domain.CodeReauthenticationRequired)
	}
	runs := e.hasher.runs()
	for _, pw := range []string{mfaPassword, "nope"} {
		if de := e.refusal(t, "at the limit", cur, proof(pw, totpValue(e.totpNow())), domain.CodeRateLimited); de.RetryAfter <= 0 {
			t.Errorf("RetryAfter = %v, want above 0", de.RetryAfter)
		}
	}
	if n := e.hasher.runs() - runs; n != 0 {
		t.Errorf("%d hashes at the limit, want 0", n)
	}
	if n := e.failures(t, e.accountID); n != 10 {
		t.Errorf("factor_failures = %d, want 10", n)
	}
}

// TestReauthLimitUnderLock: failures that reach L-11 between the two calls refuse the second,
// before the code is verified.
func TestReauthLimitUnderLock(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.accountID)
	passed, err := e.reauth.Password(t.Context(), app.ReauthRequest{Current: cur, Meta: app.RequestMeta{IP: mfaIP},
		Proof: proof(mfaPassword, recoveryValue(mfaCodes[0])), Action: testAction})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", e.accountID)
	checkDomainCode(t, "at the limit", e.reauth.Do(t.Context(), passed, neverRun(t)), domain.CodeRateLimited)
	if n := e.count(t, "SELECT count(*) FROM recovery_codes WHERE account_id = ? AND used_at IS NOT NULL", e.accountID); n != 0 {
		t.Errorf("%d codes used, want 0", n)
	}
}

func neverRun(t *testing.T) func(context.Context, app.Reauthenticated) (answer, err error) {
	return func(context.Context, app.Reauthenticated) (answer, err error) {
		t.Error("the operation ran")
		return nil, nil
	}
}

// TestReauthRaces: what changed between the two calls is decided again under the lock.
func TestReauthRaces(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	for _, tc := range []struct {
		name, set string
		code      domain.Code
	}{
		{"session revoked", "UPDATE sessions SET revoked_at = now(), revoke_reason = 'signed_out' WHERE account_id = ?", domain.CodeTokenInvalid},
		{"password changed", "UPDATE password_credentials SET changed_at = changed_at + interval '1 second' WHERE account_id = ?", domain.CodeReauthenticationRequired},
		{"account suspended", "UPDATE accounts SET status = 'suspended', status_reason = 'review' WHERE id = ?", domain.CodeAccountRestricted},
	} {
		cur, bucket := e.browser(t, e.plainID)
		passed, err := e.reauth.Password(t.Context(), app.ReauthRequest{Current: cur, Meta: app.RequestMeta{IP: mfaIP},
			Proof: proof(mfaPassword), Action: testAction})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		e.exec(t, tc.set, e.plainID)
		version := e.version(t, e.plainID)
		checkDomainCode(t, tc.name, e.reauth.Do(t.Context(), passed, neverRun(t)), tc.code)
		if v := e.version(t, e.plainID); v != version {
			t.Errorf("%s: version %d, want %d", tc.name, v, version)
		}
		if n := e.bucketFailures(t, e.plainID, bucket); n != 0 {
			t.Errorf("%s: counted as a wrong password", tc.name)
		}
		var failed any
		if tc.code == domain.CodeReauthenticationRequired {
			failed = "password_changed"
		}
		if a := e.last(t, testAction); a["code"] != string(tc.code) || a["failed"] != failed {
			t.Errorf("%s: audit %v, want code %s, failed %v", tc.name, a, tc.code, failed)
		}
	}
	// The first call refuses a session and an account that changed before it, hashing nothing.
	runs := e.hasher.runs()
	cur, _ := e.browser(t, e.plainID)
	e.refused(t, "suspended before", cur, proof(mfaPassword), domain.CodeAccountRestricted)
	e.exec(t, "UPDATE accounts SET status = 'active', status_reason = NULL WHERE id = ?", e.plainID)
	e.exec(t, "UPDATE sessions SET revoked_at = now(), revoke_reason = 'signed_out' WHERE account_id = ?", e.plainID)
	e.refused(t, "revoked before", cur, proof(mfaPassword), domain.CodeTokenInvalid)
	other := e.open(t, e.accountID, "web", nil)
	other.AccountID = e.plainID
	e.refused(t, "another account's session", other, proof(mfaPassword), domain.CodeTokenInvalid)
	if n := e.hasher.runs() - runs; n != 0 {
		t.Errorf("%d hashes, want 0", n)
	}
}

// TestReauthFactorConfirmedMeanwhile: TOTP confirmed between the calls is required under the lock.
func TestReauthFactorConfirmedMeanwhile(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.plainID)
	passed, err := e.reauth.Password(t.Context(), app.ReauthRequest{Current: cur, Meta: app.RequestMeta{IP: mfaIP},
		Proof: proof(mfaPassword), Action: testAction})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := e.repo.StartTOTP(t.Context(), e.plainID, mfaSecret); err != nil || !ok {
		t.Fatalf("StartTOTP = %t, %v", ok, err)
	}
	if ok, err := e.repo.ConfirmTOTP(t.Context(), e.plainID, 1); err != nil || !ok {
		t.Fatalf("ConfirmTOTP = %t, %v", ok, err)
	}
	checkDomainCode(t, "factor confirmed meanwhile", e.reauth.Do(t.Context(), passed, neverRun(t)), domain.CodeReauthenticationRequired)
	if n := e.failures(t, e.plainID); n != 1 {
		t.Errorf("factor_failures = %d, want 1", n)
	}
	if a := e.last(t, testAction); a["failed"] != "second_factor_missing" {
		t.Errorf("audit %v, want failed second_factor_missing", a)
	}
}

// TestReauthOpRefused: an operation that refuses after the factor passed rolls everything back:
// the recovery code is unused and still good, no notice goes out, and the refusal is audited.
func TestReauthOpRefused(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, bucket := e.browser(t, e.accountID)
	e.refused(t, "wrong password", cur, proof("nope"), domain.CodeReauthenticationRequired)
	version := e.version(t, e.accountID)
	p := proof(mfaPassword, recoveryValue(mfaCodes[0]))
	passed, err := e.reauth.Password(t.Context(), app.ReauthRequest{Current: cur, Meta: app.RequestMeta{IP: mfaIP}, Proof: p, Action: testAction})
	if err != nil {
		t.Fatal(err)
	}
	refusal := &domain.Error{Code: domain.CodePasswordRejected}
	err = e.reauth.Do(t.Context(), passed, func(context.Context, app.Reauthenticated) (answer, err error) { return refusal, nil })
	checkDomainCode(t, "refused by the operation", err, domain.CodePasswordRejected)
	if v := e.version(t, e.accountID); v != version {
		t.Errorf("version %d, want %d", v, version)
	}
	if n := e.bucketFailures(t, e.accountID, bucket); n != 1 {
		t.Errorf("bucket failures %d, want 1 (not reset)", n)
	}
	if got := e.notices(t, message.NoticeRecoveryCodes); len(got) != 0 {
		t.Errorf("notices %v, want none", got)
	}
	audits := e.audits(t, testAction)
	if last := audits[len(audits)-1]; last["code"] != "PASSWORD_REJECTED" || last["outcome"] != "failure" {
		t.Errorf("last audit %v, want the refusal", last)
	}
	injected := errors.New("injected")
	err = e.reauth.Do(t.Context(), passed, func(context.Context, app.Reauthenticated) (answer, err error) { return nil, injected })
	if !errors.Is(err, injected) || len(e.audits(t, testAction)) != len(audits) {
		t.Errorf("a failing operation: %v; want the failure, unaudited", err)
	}
	e.mustRun(t, "the same code again", cur, p)
}

// TestReauthConcurrentCode: of two operations presenting one code at once, one runs (I-18, I-19).
func TestReauthConcurrentCode(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.accountID)
	for name, v := range map[string]app.SecondFactorValue{"totp": totpValue(e.totpNow()), "recovery code": recoveryValue(mfaCodes[1])} {
		var (
			wg   sync.WaitGroup
			ran  [2]bool
			errs [2]error
		)
		for i := range 2 {
			wg.Go(func() { ran[i], errs[i] = e.run(t, cur, proof(mfaPassword, v)) })
		}
		wg.Wait()
		if ran[0] == ran[1] {
			t.Errorf("%s: ran %v (%v); want exactly one", name, ran, errs)
		}
		for i := range 2 {
			if !ran[i] {
				checkDomainCode(t, name, errs[i], domain.CodeReauthenticationRequired)
			}
		}
	}
}

// TestReauthRequireAndShadow: Require refuses before any hash and again under the lock; Shadow
// runs on a wrong password and a missing factor, not on a pass.
func TestReauthRequireAndShadow(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.accountID)
	plain, _ := e.browser(t, e.plainID)
	need := func(hasTOTP bool) error {
		if !hasTOTP {
			return &domain.Error{Code: domain.CodeMFAStateInvalid}
		}
		return nil
	}
	shadows := 0
	req := func(c app.CurrentSession, p app.ReauthProof) app.ReauthRequest {
		return app.ReauthRequest{Current: c, Proof: p, Meta: app.RequestMeta{IP: mfaIP}, Action: testAction, Require: need,
			Shadow: func(context.Context) error { shadows++; return nil }}
	}
	_, err := e.reauth.Password(t.Context(), req(plain, proof("nope")))
	checkDomainCode(t, "without TOTP", err, domain.CodeMFAStateInvalid)
	if e.hasher.runs() != 0 || shadows != 0 {
		t.Errorf("%d hashes, %d shadows before Require; want none", e.hasher.runs(), shadows)
	}
	for i, p := range []app.ReauthProof{proof("nope"), proof(mfaPassword)} {
		_, err := e.reauth.Password(t.Context(), req(cur, p))
		checkDomainCode(t, "failed", err, domain.CodeReauthenticationRequired)
		if shadows != i+1 {
			t.Errorf("shadow ran %d times, want %d", shadows, i+1)
		}
	}
	passed, err := e.reauth.Password(t.Context(), req(cur, proof(mfaPassword, totpValue(e.totpNow()))))
	if err != nil || shadows != 2 {
		t.Fatalf("pass: %v, %d shadows; want 2", err, shadows)
	}
	e.exec(t, "DELETE FROM totp_factors WHERE account_id = ?", e.accountID)
	checkDomainCode(t, "TOTP removed meanwhile", e.reauth.Do(t.Context(), passed, neverRun(t)), domain.CodeMFAStateInvalid)
}

// TestReauthLimits: every reauthentication hits L-2, and L-12 too when it carries a second
// factor; a refusal is not audited.
func TestReauthLimits(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.accountID)
	key := app.IPKey(mfaIP)
	signIn, verify := e.limiter.Hits(app.RuleSignInIP, key), e.limiter.Hits(app.RuleVerifyIP, key)
	e.refused(t, "no factor", cur, proof(mfaPassword), domain.CodeReauthenticationRequired)
	e.mustRun(t, "factor", cur, proof(mfaPassword, totpValue(e.totpNow())))
	if s, v := e.limiter.Hits(app.RuleSignInIP, key)-signIn, e.limiter.Hits(app.RuleVerifyIP, key)-verify; s != 2 || v != 1 {
		t.Errorf("hits: L-2 %d, L-12 %d; want 2 and 1", s, v)
	}
	audits, runs := len(e.audits(t, testAction)), e.hasher.runs()
	for e.limiter.Hits(app.RuleSignInIP, key) < 1000 {
		_ = e.deps.Limits.CheckIP(t.Context(), app.RuleSignInIP, mfaIP)
	}
	e.refused(t, "past L-2", cur, proof(mfaPassword), domain.CodeRateLimited)
	if len(e.audits(t, testAction)) != audits || e.hasher.runs() != runs {
		t.Error("a per-IP refusal was audited or hashed")
	}
}

// TestReauthOrigin: another client's Origin is refused, audited and writes nothing else.
func TestReauthOrigin(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.plainID)
	refusedOrigin(t, e.su, testAction, func() error {
		_, err := e.reauth.Password(t.Context(), app.ReauthRequest{Current: cur, Proof: proof(mfaPassword),
			Meta: app.RequestMeta{IP: mfaIP, Origin: otherOrigin}, Action: testAction})
		return err
	})
}

// TestReauthOverloaded: no hashing slot is a server condition: nothing is counted or audited.
func TestReauthOverloaded(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, bucket := e.browser(t, e.plainID)
	e.hasher.err = app.ErrOverloaded
	if ran, err := e.run(t, cur, proof("nope")); ran || !errors.Is(err, app.ErrOverloaded) {
		t.Errorf("overloaded: ran %t, %v", ran, err)
	}
	if n, a := e.bucketFailures(t, e.plainID, bucket), e.audits(t, testAction); n != 0 || len(a) != 0 {
		t.Errorf("%d failures, audits %v; want none", n, a)
	}
}

func TestNewReauthenticationRefuses(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	if _, err := app.NewReauthentication(app.ReauthDeps{}, e.ropts); err == nil {
		t.Error("no dependencies: accepted")
	}
	d := e.rdeps
	d.Factors = nil
	if _, err := app.NewReauthentication(d, e.ropts); err == nil || !strings.Contains(err.Error(), "Factors") {
		t.Errorf("no Factors: %v", err)
	}
	if _, err := app.NewReauthentication(e.rdeps, app.ReauthOptions{Origins: testOrigins}); err == nil {
		t.Error("no throttle policy: accepted")
	}
}

// TestReauthPrints: no form of the request or the pass prints a value.
func TestReauthPrints(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.accountID)
	code := e.totpNow()
	req := app.ReauthRequest{Current: cur, Proof: proof(mfaPassword, totpValue(code)), Meta: app.RequestMeta{IP: mfaIP}, Action: testAction}
	passed, err := e.reauth.Password(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []any{req.Proof, req, passed, *passed} {
		if out := printed(v); strings.Contains(out, mfaPassword) || strings.Contains(out, string(code)) || strings.Contains(out, "phc:") {
			t.Errorf("%T prints a secret: %s", v, out)
		}
	}
}

// TestReauthVerifyIPLimit: past L-12 a request with a second factor is refused before any hash,
// uncounted and unaudited; one without a factor is not under L-12.
func TestReauthVerifyIPLimit(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.accountID)
	e.exhaust(t, app.RuleVerifyIP)
	e.refused(t, "past L-12", cur, proof(mfaPassword, totpValue(e.totpNow())), domain.CodeRateLimited)
	if n, a := e.failures(t, e.accountID), e.audits(t, testAction); n != 0 || len(a) != 0 || e.hasher.runs() != 0 {
		t.Errorf("%d failures, audits %v, %d hashes; want none", n, a, e.hasher.runs())
	}
	plain, _ := e.browser(t, e.plainID)
	e.mustRun(t, "without a factor", plain, proof(mfaPassword))
}

// TestReauthBadRequest: a second factor holding none or both kinds, and a request without an audit
// action, are refused before anything is checked, whether or not the password is right.
func TestReauthBadRequest(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.accountID)
	for _, pw := range []string{mfaPassword, "nope"} {
		for _, v := range []app.SecondFactorValue{{}, {TOTP: e.totpNow(), RecoveryCode: flow.Secret(mfaCodes[0])}} {
			e.refused(t, "malformed factor", cur, proof(pw, v), domain.CodeValidationFailed)
		}
		_, err := e.reauth.Password(t.Context(), app.ReauthRequest{Current: cur, Proof: proof(pw), Meta: app.RequestMeta{IP: mfaIP}})
		if de := (*domain.Error)(nil); err == nil || errors.As(err, &de) {
			t.Errorf("no action: %v, want a plain error", err)
		}
	}
	if e.hasher.runs() != 0 || e.failures(t, e.accountID) != 0 {
		t.Errorf("%d hashes, %d failures; want none", e.hasher.runs(), e.failures(t, e.accountID))
	}
}

// TestReauthBrokenHash: a stored hash that cannot be verified is a fault naming the account, not a
// wrong password.
func TestReauthBrokenHash(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, bucket := e.browser(t, e.plainID)
	for _, fault := range []error{app.ErrPasswordHashInvalid, app.ErrPepperKeyUnknown} {
		e.hasher.err = fault
		if _, err := e.run(t, cur, proof(mfaPassword)); !errors.Is(err, fault) || hasDomainCode(err, domain.CodeReauthenticationRequired) {
			t.Errorf("%v: %v, want the fault", fault, err)
		}
		if !strings.Contains(e.logs.String(), fault.Error()) || !strings.Contains(e.logs.String(), "account_id="+e.plainID.String()) {
			t.Errorf("%v: the log does not name the fault and the account", fault)
		}
	}
	if n, a := e.bucketFailures(t, e.plainID, bucket), e.audits(t, testAction); n != 0 || len(a) != 0 {
		t.Errorf("%d failures, audits %v; want none", n, a)
	}
}

// TestReauthCountsWithoutAudit: a failure whose audit entry cannot be written is counted and
// answered as any other, so that a broken audit neither lifts the throttle nor tells which part
// was wrong.
func TestReauthCountsWithoutAudit(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, bucket := e.browser(t, e.accountID)
	e.breakAudit(t, "failure")
	e.refused(t, "wrong password", cur, proof("nope"), domain.CodeReauthenticationRequired)
	e.refused(t, "missing factor", cur, proof(mfaPassword), domain.CodeReauthenticationRequired)
	if b, f := e.bucketFailures(t, e.accountID, bucket), e.failures(t, e.accountID); b != 1 || f != 1 {
		t.Errorf("bucket %d, factor %d; want 1 and 1", b, f)
	}
	if !strings.Contains(e.logs.String(), "audit write failed") {
		t.Error("the lost entries are not logged")
	}
}

// TestReauthCountsAfterDisconnect: a client that goes away once its guess is judged does not keep
// it from being counted and audited.
func TestReauthCountsAfterDisconnect(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, bucket := e.browser(t, e.accountID)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.hasher.onVerify = cancel
	_, err := e.reauth.Password(ctx, app.ReauthRequest{Current: cur, Proof: proof("nope"), Meta: app.RequestMeta{IP: mfaIP}, Action: testAction})
	checkDomainCode(t, "wrong password", err, domain.CodeReauthenticationRequired)
	e.hasher.onVerify = nil

	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	d := e.rdeps
	d.UnitOfWork = hookUoW{UnitOfWork: d.UnitOfWork, after: cancel}
	reauth, err := app.NewReauthentication(d, e.ropts)
	if err != nil {
		t.Fatal(err)
	}
	passed, err := reauth.Password(ctx, app.ReauthRequest{Current: cur, Proof: proof(mfaPassword, totpValue(e.wrongTOTP())),
		Meta: app.RequestMeta{IP: mfaIP}, Action: testAction})
	if err != nil {
		t.Fatal(err)
	}
	checkDomainCode(t, "wrong factor", reauth.Do(ctx, passed, neverRun(t)), domain.CodeReauthenticationRequired)
	if b, f, a := e.bucketFailures(t, e.accountID, bucket), e.failures(t, e.accountID), len(e.audits(t, testAction)); b != 1 || f != 1 || a != 2 {
		t.Errorf("bucket %d, factor %d, audits %d; want 1, 1 and 2", b, f, a)
	}
}

// TestReauthAuditFails: an operation whose success cannot be audited does not commit.
func TestReauthAuditFails(t *testing.T) {
	t.Parallel()
	e := newReauthEnv(t)
	cur, _ := e.browser(t, e.accountID)
	e.breakAudit(t, "success")
	before := tables(t, e.su)
	if _, err := e.run(t, cur, proof(mfaPassword, recoveryValue(mfaCodes[0]))); err == nil {
		t.Error("the operation succeeded unaudited")
	}
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("it wrote (-before +after):\n%s", diff)
	}
}

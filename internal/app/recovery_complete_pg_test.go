package app_test

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

const newPassword = "a brand new passphrase"

// otherCode is a six-digit code that is not code.
func otherCode(code flow.Secret) flow.Secret {
	if string(code) == "000000" {
		return flow.Secret("111111")
	}
	return flow.Secret("000000")
}

// resetEvents returns the second_factor of each stored account.password_reset event.
func (e *recoveryEnv) resetEvents(t *testing.T) []string {
	t.Helper()
	rows, err := e.su.QueryContext(t.Context(),
		"SELECT body->>'second_factor' FROM outbox WHERE destination = 'event' AND type = 'account.password_reset' ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

// TestCompleteTOTPNeedsSecondFactor checks T-5's first half and D-10: the link alone never resets
// an account with TOTP. Without a factor the request is invalid; a wrong code is CODE_INVALID
// with the flow's attempts left; a TOTP code or a recovery code completes it.
func TestCompleteTOTPNeedsSecondFactor(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	token, s := e.started(t, mfaEmail)
	if s.Proof != flow.ProofTOTP {
		t.Fatalf("proof = %s, want totp", s.Proof)
	}
	before := e.passwordHash(t, e.accountID)
	wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, nil), domain.CodeValidationFailed)
	de := asCode(t, e.complete(t, s.FlowID, token, newPassword, totpValue(flow.Secret("000000")), nil), domain.CodeCodeInvalid)
	if de.AttemptsLeft == nil || *de.AttemptsLeft != 4 {
		t.Errorf("attempts_left = %v, want 4", de.AttemptsLeft)
	}
	if got := e.passwordHash(t, e.accountID); got != before {
		t.Fatal("the password changed without the second factor")
	}
	if err := e.complete(t, s.FlowID, token, newPassword, totpValue(e.totpNow()), nil); err != nil {
		t.Fatal(err)
	}
	if got := e.passwordHash(t, e.accountID); got != "phc:"+newPassword {
		t.Errorf("hash = %q, want the new password's", got)
	}
	if got := e.resetEvents(t); !slices.Equal(got, []string{"totp"}) {
		t.Errorf("events = %v, want one with totp", got)
	}
}

// TestCompleteRecoveryCode checks that a recovery code is a second factor for a reset: it is used
// (I-18), the recovery-codes notice is written and the event says recovery_code.
func TestCompleteRecoveryCode(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	token, s := e.started(t, mfaEmail)
	if err := e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{RecoveryCode: flow.Secret(mfaCodes[0])}, nil); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, "SELECT count(*) FROM recovery_codes WHERE account_id = ? AND used_at IS NOT NULL", e.accountID); n != 1 {
		t.Errorf("%d recovery codes used, want 1", n)
	}
	if n := len(e.notices(t, message.NoticeRecoveryCodes)); n != 1 {
		t.Errorf("%d recovery-code notices, want 1", n)
	}
	if got := e.resetEvents(t); !slices.Equal(got, []string{"recovery_code"}) {
		t.Errorf("events = %v, want one with recovery_code", got)
	}
}

// TestCompleteEffects checks T-5's second half and TDD-02 §6 step 3: the reset of a suspended
// account with TOTP sets the password, revokes every session, clears the sign-in throttles,
// completes the flow, sends the notice and emits the event, and leaves the status and the TOTP
// factor unchanged.
func TestCompleteEffects(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	e.setStatus(t, e.accountID, account.StatusSuspended)
	sessions := [][]byte{e.addSession(t, e.accountID), e.addSession(t, e.accountID)}
	e.exec(t, "INSERT INTO sign_in_throttles (account_id, bucket, failures, updated_at) VALUES (?, 'untrusted', 7, now())", e.accountID)
	var secretBefore []byte
	if err := e.su.QueryRowContext(t.Context(), "SELECT secret FROM totp_factors WHERE account_id = ?", e.accountID).Scan(&secretBefore); err != nil {
		t.Fatal(err)
	}
	token, s := e.started(t, mfaEmail)
	if err := e.complete(t, s.FlowID, token, newPassword, totpValue(e.totpNow()), nil); err != nil {
		t.Fatal(err)
	}
	for i, h := range sessions {
		if got := e.session(t, h); got.Live || got.RevokeReason != session.RevokePasswordReset {
			t.Errorf("session %d: live %t, reason %q; want revoked for password_reset", i, got.Live, got.RevokeReason)
		}
	}
	if n := e.count(t, "SELECT count(*) FROM sign_in_throttles WHERE account_id = ?", e.accountID); n != 0 {
		t.Errorf("%d throttle rows, want none", n)
	}
	a, err := e.repo.Get(t.Context(), e.accountID)
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != account.StatusSuspended {
		t.Errorf("status = %s, want suspended", a.Status)
	}
	var (
		secretAfter []byte
		confirmed   bool
	)
	if err := e.su.QueryRowContext(t.Context(), "SELECT secret, confirmed_at IS NOT NULL FROM totp_factors WHERE account_id = ?",
		e.accountID).Scan(&secretAfter, &confirmed); err != nil {
		t.Fatal(err)
	}
	if !confirmed || string(secretAfter) != string(secretBefore) {
		t.Error("the TOTP factor changed")
	}
	if got := e.resetFlows(t, e.accountID); !slices.Equal(got, []bool{false}) {
		t.Errorf("reset flows (open) = %v, want one, closed", got)
	}
	if n := e.count(t, "SELECT count(*) FROM flows WHERE id = ? AND completed_at IS NOT NULL", s.FlowID); n != 1 {
		t.Error("the flow is not completed")
	}
	notices := e.notices(t, message.NoticePasswordChanged)
	if len(notices) != 1 || notices[0]["how"] != "reset" || notices[0]["occurred_at"] == nil {
		t.Errorf("password notices = %v, want one with how reset and occurred_at", notices)
	}
	if n := e.count(t, "SELECT count(*) FROM auth_audit WHERE action = 'password_reset.complete' AND outcome = 'success'"); n != 1 {
		t.Errorf("%d completion audits, want 1", n)
	}
	// The token is used: the reset cannot be completed again.
	wantCode(t, e.complete(t, s.FlowID, token, "another new passphrase", totpValue(e.totpNow()), nil), domain.CodeChallengeClosed)
}

// TestCompleteRedecidesProof checks that completion decides the proof again under the lock: a
// TOTP factor confirmed after start makes the reset refuse a completion without it.
func TestCompleteRedecidesProof(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	id := e.newAccount(t, "plain@example.org", false)
	token, s := e.started(t, "plain@example.org")
	if s.Proof != flow.ProofNone {
		t.Fatalf("proof = %s, want none", s.Proof)
	}
	if ok, err := e.repo.StartTOTP(t.Context(), id, mfaSecret); err != nil || !ok {
		t.Fatalf("StartTOTP = %v, %v", ok, err)
	}
	e.exec(t, "UPDATE totp_factors SET confirmed_at = now() WHERE account_id = ?", id)
	before := e.passwordHash(t, id)
	wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, nil), domain.CodeChallengeClosed)
	if e.passwordHash(t, id) != before {
		t.Error("the password changed with the link alone on an account with TOTP")
	}
}

// TestCompleteFlowIDMismatch checks I-20: the link token of one reset does not complete another
// flow id.
func TestCompleteFlowIDMismatch(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	e.newAccount(t, "plain@example.org", false)
	token, _ := e.started(t, "plain@example.org")
	_, other := e.started(t, mfaEmail)
	wantCode(t, e.complete(t, other.FlowID, token, newPassword, app.SecondFactorValue{}, nil), domain.CodeChallengeClosed)
	wantCode(t, e.complete(t, uuid.New(), token, newPassword, app.SecondFactorValue{}, nil), domain.CodeChallengeClosed)
}

// TestCompleteNotStarted checks that a reset whose link was never opened cannot complete: start
// chooses the proof.
func TestCompleteNotStarted(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	e.newAccount(t, "plain@example.org", false)
	token := e.link(t, "plain@example.org")
	var id uuid.UUID
	if err := e.su.QueryRowContext(t.Context(), "SELECT id FROM flows WHERE kind = 'password_reset'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	wantCode(t, e.complete(t, id, token, newPassword, app.SecondFactorValue{}, nil), domain.CodeChallengeClosed)
}

// TestCompleteFlowClosesAfterFiveWrong checks L-10: the fifth wrong code closes the flow.
func TestCompleteFlowClosesAfterFiveWrong(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	token, s := e.started(t, mfaEmail)
	for range 4 {
		wantCode(t, e.complete(t, s.FlowID, token, newPassword, totpValue(flow.Secret("000000")), nil), domain.CodeCodeInvalid)
	}
	wantCode(t, e.complete(t, s.FlowID, token, newPassword, totpValue(flow.Secret("000000")), nil), domain.CodeChallengeClosed)
	wantCode(t, e.complete(t, s.FlowID, token, newPassword, totpValue(e.totpNow()), nil), domain.CodeChallengeClosed)
}

// TestCompleteFactorLimit checks L-11: at the limit the request is refused before any code is
// checked, so a right code is not used.
func TestCompleteFactorLimit(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	token, s := e.started(t, mfaEmail)
	e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", e.accountID)
	de := asCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{RecoveryCode: flow.Secret(mfaCodes[0])}, nil),
		domain.CodeRateLimited)
	if de.RetryAfter <= 0 {
		t.Errorf("retry after = %v, want > 0", de.RetryAfter)
	}
	if n := e.count(t, "SELECT count(*) FROM recovery_codes WHERE account_id = ? AND used_at IS NOT NULL", e.accountID); n != 0 {
		t.Errorf("%d recovery codes used, want none", n)
	}
}

// smsAccount is an account without TOTP with a verified phone, reset with the step-up on.
func smsAccount(t *testing.T) (*recoveryEnv, uuid.UUID, flow.Secret, app.ResetStarted) {
	t.Helper()
	e := newRecoveryEnv(t, withStepUp)
	id := e.newAccount(t, "plain@example.org", false)
	e.addPhone(t, id, recoveryPhone, true)
	token, s := e.started(t, "plain@example.org")
	if s.Proof != flow.ProofSMS {
		t.Fatalf("proof = %s, want sms", s.Proof)
	}
	return e, id, token, s
}

// TestCompleteSMS checks T-38: with the step-up on, an account without TOTP but with a verified
// phone needs the SMS code; a wrong one is CODE_INVALID, the right one completes the reset.
func TestCompleteSMS(t *testing.T) {
	t.Parallel()
	e, id, token, s := smsAccount(t)
	wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, nil), domain.CodeValidationFailed)
	code := e.stepUpCode(t)
	wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, otherCode(code)), domain.CodeCodeInvalid)
	if err := e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, code); err != nil {
		t.Fatal(err)
	}
	if got := e.passwordHash(t, id); got != "phc:"+newPassword {
		t.Errorf("hash = %q, want the new password's", got)
	}
	if got := e.resetEvents(t); !slices.Equal(got, []string{"sms"}) {
		t.Errorf("events = %v, want one with sms", got)
	}
}

// TestCompleteSMSAttemptsCommit checks I-4 on the step-up code: each wrong try is stored, the
// third closes the challenge, and the right code is then refused.
func TestCompleteSMSAttemptsCommit(t *testing.T) {
	t.Parallel()
	e, id, token, s := smsAccount(t)
	code := e.stepUpCode(t)
	bad := otherCode(code)
	for range 2 {
		wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, bad), domain.CodeCodeInvalid)
	}
	wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, bad), domain.CodeChallengeClosed)
	wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, code), domain.CodeChallengeClosed)
	if n := e.count(t, "SELECT attempts FROM challenges WHERE purpose = 'reset_step_up'"); n != 3 {
		t.Errorf("attempts = %d, want 3", n)
	}
	if e.passwordHash(t, id) == "phc:"+newPassword {
		t.Error("the password changed")
	}
}

// TestCompleteStepUpPhoneRetired checks that the step-up code of a phone the account no longer
// holds does not complete the reset.
func TestCompleteStepUpPhoneRetired(t *testing.T) {
	t.Parallel()
	e, id, token, s := smsAccount(t)
	code := e.stepUpCode(t)
	e.exec(t, "UPDATE identifiers SET retired_at = now() WHERE account_id = ? AND type = 'phone'", id)
	wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, code), domain.CodeChallengeClosed)
	if n := e.count(t, "SELECT attempts FROM challenges WHERE purpose = 'reset_step_up'"); n != 0 {
		t.Errorf("step-up attempts = %d, want none", n)
	}
	if e.passwordHash(t, id) == "phc:"+newPassword {
		t.Error("the password changed")
	}
}

// TestCompleteNone checks T-38's other half: with no TOTP and no step-up, the link suffices.
func TestCompleteNone(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t, withStepUp)
	id := e.newAccount(t, "plain@example.org", false) // no phone
	token, s := e.started(t, "plain@example.org")
	if s.Proof != flow.ProofNone {
		t.Fatalf("proof = %s, want none", s.Proof)
	}
	if err := e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.passwordHash(t, id); got != "phc:"+newPassword {
		t.Errorf("hash = %q, want the new password's", got)
	}
	if got := e.resetEvents(t); !slices.Equal(got, []string{"none"}) {
		t.Errorf("events = %v, want one with none", got)
	}
}

// TestCompletePolicyRejectedChangesNothing checks that a new password the policy refuses is
// PASSWORD_REJECTED with its reasons, before anything is hashed, used or counted.
func TestCompletePolicyRejectedChangesNothing(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	token, s := e.started(t, mfaEmail)
	h := e.deps.Hasher.(*recoveryHasher)
	de := asCode(t, e.complete(t, s.FlowID, token, "short", app.SecondFactorValue{RecoveryCode: flow.Secret(mfaCodes[0])}, nil),
		domain.CodePasswordRejected)
	if !slices.Contains(de.Reasons, "too_short") {
		t.Errorf("reasons = %v, want too_short", de.Reasons)
	}
	de = asCode(t, e.complete(t, s.FlowID, token, "my mailbox is mfa@example.org", totpValue(e.totpNow()), nil),
		domain.CodePasswordRejected)
	if !slices.Contains(de.Reasons, "contains_identifier") {
		t.Errorf("reasons = %v, want contains_identifier", de.Reasons)
	}
	if h.calls != 0 {
		t.Errorf("%d hashes, want none", h.calls)
	}
	if n := e.count(t, "SELECT count(*) FROM recovery_codes WHERE used_at IS NOT NULL"); n != 0 {
		t.Errorf("%d recovery codes used, want none", n)
	}
	if n := e.count(t, "SELECT factor_failures FROM accounts WHERE id = ?", e.accountID); n != 0 {
		t.Errorf("factor failures = %d, want 0", n)
	}
}

// TestCompleteErasesSecrets checks I-5: once the reset completes, none of its challenges holds a
// secret.
func TestCompleteErasesSecrets(t *testing.T) {
	t.Parallel()
	e, _, token, s := smsAccount(t)
	if err := e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, e.stepUpCode(t)); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, "SELECT count(*) FROM challenges WHERE flow_id = ? AND (secret IS NOT NULL OR closed_at IS NULL)", s.FlowID); n != 0 {
		t.Errorf("%d challenges open or holding a secret, want none", n)
	}
	if n := e.count(t, "SELECT count(*) FROM challenges WHERE flow_id = ? AND consumed_at IS NOT NULL", s.FlowID); n != 2 {
		t.Errorf("%d challenges consumed, want 2 (the link and the code)", n)
	}
}

// txTracker is a UnitOfWork that reports whether a transaction is open.
type txTracker struct {
	app.UnitOfWork
	open atomic.Int32
}

func (u *txTracker) Do(ctx context.Context, fn func(ctx context.Context) error) error {
	return u.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		u.open.Add(1)
		defer u.open.Add(-1)
		return fn(ctx)
	})
}

// TestCompleteHashesOutsideTransaction checks G-4: the new password is hashed before any
// transaction opens.
func TestCompleteHashesOutsideTransaction(t *testing.T) {
	t.Parallel()
	e, _, token, s := smsAccount(t)
	u := &txTracker{UnitOfWork: e.deps.UnitOfWork}
	h := &recoveryHasher{inTx: func() bool { return u.open.Load() > 0 }}
	d := e.deps
	d.UnitOfWork, d.Hasher = u, h
	rec, err := app.NewRecovery(d, e.opts)
	if err != nil {
		t.Fatal(err)
	}
	err = rec.Complete(t.Context(), app.CompleteReset{FlowID: s.FlowID, Token: token, NewPassword: []byte(newPassword),
		Code: e.stepUpCode(t), IP: mfaIP})
	if err != nil {
		t.Fatal(err)
	}
	if h.calls != 1 {
		t.Errorf("%d hashes, want 1", h.calls)
	}
}

// TestCompleteConcurrent checks a double submission: one completion succeeds, the other is
// CHALLENGE_CLOSED, and one event is written.
func TestCompleteConcurrent(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	e.newAccount(t, "plain@example.org", false)
	token, s := e.started(t, "plain@example.org")
	var (
		wg   sync.WaitGroup
		errs [2]error
	)
	for i := range errs {
		wg.Go(func() {
			errs[i] = e.rec.Complete(context.Background(), app.CompleteReset{FlowID: s.FlowID, Token: token,
				NewPassword: []byte(newPassword), IP: mfaIP})
		})
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
			continue
		}
		wantCode(t, err, domain.CodeChallengeClosed)
	}
	if ok != 1 {
		t.Errorf("%d completions succeeded, want 1", ok)
	}
	if got := e.resetEvents(t); len(got) != 1 {
		t.Errorf("%d events, want 1", len(got))
	}
}

// TestCompleteFieldErrors checks the proof fields: both at once, or one the flow does not ask
// for, is VALIDATION_FAILED.
func TestCompleteFieldErrors(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	e.newAccount(t, "plain@example.org", false)
	token, s := e.started(t, "plain@example.org")
	wantCode(t, e.complete(t, s.FlowID, token, newPassword, totpValue(flow.Secret("123456")), nil), domain.CodeValidationFailed)
	wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, flow.Secret("123456")), domain.CodeValidationFailed)
	wantCode(t, e.complete(t, s.FlowID, token, newPassword, totpValue(flow.Secret("123456")), flow.Secret("123456")),
		domain.CodeValidationFailed)
}

// TestRecoveryLeaksNothing checks G-6 and T-9: after resets by every proof, no identifier value,
// token, code, password or masked phone appears in the audit details, the events, the delivery
// requests or the log.
func TestRecoveryLeaksNothing(t *testing.T) {
	t.Parallel()
	e, _, token, s := smsAccount(t)
	code := e.stepUpCode(t)
	_ = e.complete(t, s.FlowID, token, "tiny7", app.SecondFactorValue{}, code)
	_ = e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, otherCode(code))
	if err := e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, code); err != nil {
		t.Fatal(err)
	}
	mtoken, ms := e.started(t, mfaEmail)
	_ = e.complete(t, ms.FlowID, mtoken, newPassword, totpValue(flow.Secret("000000")), nil)
	if err := e.complete(t, ms.FlowID, mtoken, newPassword, totpValue(e.totpNow()), nil); err != nil {
		t.Fatal(err)
	}
	var stored []string
	for _, q := range []string{"SELECT coalesce(details::text, '') FROM auth_audit", "SELECT body::text FROM outbox"} {
		rows, err := e.su.QueryContext(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			stored = append(stored, s)
		}
		_ = rows.Close()
	}
	stored = append(stored, e.logs.String())
	all := strings.Join(stored, "\n")
	for _, secret := range []string{"plain@example.org", mfaEmail, recoveryPhone, "••••••••0100", string(token), string(mtoken),
		string(code), newPassword, "tiny7"} {
		if strings.Contains(all, secret) {
			t.Errorf("%q is stored or logged", secret)
		}
	}
}

// TestCompleteEndsSignIns: a sign-in that passed the old password and waits for its second factor
// cannot end in a session after the reset.
func TestCompleteEndsSignIns(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	step := e.password(t, "web", "")
	token, s := e.started(t, mfaEmail)
	if err := e.complete(t, s.FlowID, token, newPassword, recoveryValue(mfaCodes[0]), nil); err != nil {
		t.Fatal(err)
	}
	if _, cancelled, reason, _ := e.flowState(t, step.FlowID); !cancelled || reason != "password_changed" {
		t.Errorf("flow cancelled %t (%s), want password_changed", cancelled, reason)
	}
	_, err := e.second(t, step.Handle, totpValue(e.totpNow()))
	wantCode(t, err, domain.CodeChallengeClosed)
}

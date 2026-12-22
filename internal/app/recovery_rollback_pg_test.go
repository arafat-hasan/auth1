package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/amqp"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/testing/eventtest"
)

// auditDetails returns the details of the audit entries with action, oldest first.
func (e *recoveryEnv) auditDetails(t *testing.T, action string) []map[string]any {
	t.Helper()
	rows, err := e.su.QueryContext(t.Context(), "SELECT details FROM auth_audit WHERE action = ? ORDER BY id", action)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var d map[string]any
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

// checkResetEvents validates every stored account.password_reset event, as the relay would
// publish it, against api/asyncapi.yaml, and returns how many there are.
func (e *recoveryEnv) checkResetEvents(t *testing.T) int {
	t.Helper()
	return e.checkEvents(t, app.EventPasswordReset)
}

// checkEvents validates every stored event of eventType as checkResetEvents does.
func (e *mfaEnv) checkEvents(t *testing.T, eventType string) int {
	t.Helper()
	rows, err := e.su.QueryContext(t.Context(), `SELECT id, subject, account_version, created_at, body
		FROM outbox WHERE destination = 'event' AND type = ? ORDER BY id`, eventType)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	v, n := eventtest.New(t), 0
	for rows.Next() {
		row := app.EventRow{Type: eventType}
		if err := rows.Scan(&row.ID, &row.AccountID, &row.AccountVersion, &row.Time, &row.Data); err != nil {
			t.Fatal(err)
		}
		msg, err := amqp.Envelope(row, "/auth1", 1)
		if err != nil {
			t.Fatal(err)
		}
		v.Check(t, msg.Body)
		n++
	}
	return n
}

// holdAddressLock takes the per-address lock of the email value in a transaction of its own and
// returns its release.
func (e *recoveryEnv) holdAddressLock(t *testing.T, value string) func() {
	t.Helper()
	bidx, err := e.bidx.Compute("email", []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := e.su.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(),
		"SELECT pg_advisory_xact_lock(hashtextextended(encode(?::bytea, 'hex'), 0))", bidx); err != nil {
		t.Fatal(err)
	}
	return func() { _ = tx.Rollback() }
}

// TestRequestEveryOutcomeTakesAddressLock checks that a request takes the per-address lock
// whether it sends (a hit) or not (a skip for the status or L-6), as a miss does
// (TestRequestMissTakesAddressLock), so the lock does not tell them apart; and that each skip is
// audited with its reason.
func TestRequestEveryOutcomeTakesAddressLock(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		setup       func(t *testing.T, e *recoveryEnv)
		wantSkipped string
	}{
		{"hit", func(*testing.T, *recoveryEnv) {}, ""},
		{"pending", func(t *testing.T, e *recoveryEnv) {
			e.exec(t, "UPDATE accounts SET status = 'pending' WHERE id = ?", e.accountID)
		}, "status"},
		{"deleted", func(t *testing.T, e *recoveryEnv) {
			e.exec(t, "UPDATE accounts SET status = 'deleted' WHERE id = ?", e.accountID)
		}, "status"},
		{"account limit", func(t *testing.T, e *recoveryEnv) {
			for range 3 {
				e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '2 minutes'")
				if err := e.request(t, mfaEmail); err != nil {
					t.Fatal(err)
				}
			}
			e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '2 minutes'")
		}, "account_limit"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newRecoveryEnv(t)
			tt.setup(t, e)
			release := e.holdAddressLock(t, mfaEmail)
			done := make(chan error, 1)
			go func() { done <- e.request(t, mfaEmail) }()
			select {
			case err := <-done:
				release()
				t.Fatalf("Request returned %v while the address lock was held", err)
			case <-time.After(300 * time.Millisecond):
			}
			release()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			audits := e.auditDetails(t, "password_reset.request")
			if len(audits) == 0 {
				t.Fatal("no request audited")
			}
			last := audits[len(audits)-1]
			if tt.wantSkipped == "" {
				if last["sent"] != true || last["skipped"] != nil {
					t.Errorf("audit details = %v, want sent", last)
				}
				return
			}
			if last["sent"] != false || last["skipped"] != tt.wantSkipped {
				t.Errorf("audit details = %v, want skipped %s", last, tt.wantSkipped)
			}
		})
	}
}

// TestCompleteWrongFactorRollsBack checks that a completion refused under the lock changes
// nothing but the failure counts: the throttle rows stay (they are cleared in the same
// transaction), the sessions stay live, the link stays open, no event, notice or password is
// written, and a wrong code counts once against L-11.
func TestCompleteWrongFactorRollsBack(t *testing.T) {
	t.Parallel()
	tests := map[string]app.SecondFactorValue{
		"wrong totp":          totpValue(flow.Secret("000000")),
		"wrong recovery code": {RecoveryCode: flow.Secret("ZZZZZ-ZZZZZ")},
	}
	for name, factor := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newRecoveryEnv(t)
			if string(e.totpNow()) == "000000" {
				t.Skip("the current TOTP code is the wrong one")
			}
			hash := e.addSession(t, e.accountID)
			e.exec(t, "INSERT INTO sign_in_throttles (account_id, bucket, failures, updated_at) VALUES (?, 'untrusted', 7, now())", e.accountID)
			token, s := e.started(t, mfaEmail)
			before := e.passwordHash(t, e.accountID)
			wantCode(t, e.complete(t, s.FlowID, token, newPassword, factor, nil), domain.CodeCodeInvalid)
			assertUnchanged(t, e, hash, before)
			if n := e.count(t, "SELECT factor_failures FROM accounts WHERE id = ?", e.accountID); n != 1 {
				t.Errorf("factor_failures = %d, want 1", n)
			}
			if n := e.count(t, "SELECT count(*) FROM recovery_codes WHERE account_id = ? AND used_at IS NOT NULL", e.accountID); n != 0 {
				t.Errorf("%d recovery codes used, want none", n)
			}
		})
	}
	t.Run("proof changed", func(t *testing.T) {
		t.Parallel()
		e := newRecoveryEnv(t)
		id := e.newAccount(t, "plain@example.org", false)
		hash := e.addSession(t, id)
		e.exec(t, "INSERT INTO sign_in_throttles (account_id, bucket, failures, updated_at) VALUES (?, 'untrusted', 7, now())", id)
		token, s := e.started(t, "plain@example.org")
		if ok, err := e.repo.StartTOTP(t.Context(), id, mfaSecret); err != nil || !ok {
			t.Fatalf("StartTOTP = %v, %v", ok, err)
		}
		e.exec(t, "UPDATE totp_factors SET confirmed_at = now() WHERE account_id = ?", id)
		before := e.passwordHash(t, id)
		wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, nil), domain.CodeChallengeClosed)
		e.accountID = id
		assertUnchanged(t, e, hash, before)
	})
	t.Run("totp removed", func(t *testing.T) {
		t.Parallel()
		e := newRecoveryEnv(t)
		token, s := e.started(t, mfaEmail)
		e.exec(t, "DELETE FROM totp_factors WHERE account_id = ?", e.accountID)
		before := e.passwordHash(t, e.accountID)
		wantCode(t, e.complete(t, s.FlowID, token, newPassword, totpValue(e.totpNow()), nil), domain.CodeChallengeClosed)
		if e.passwordHash(t, e.accountID) != before {
			t.Error("the password changed with a proof the account no longer has")
		}
	})
}

// assertUnchanged checks that a refused completion left the account's reset effects unwritten.
func assertUnchanged(t *testing.T, e *recoveryEnv, sessionHash []byte, passwordBefore string) {
	t.Helper()
	if e.passwordHash(t, e.accountID) != passwordBefore {
		t.Error("the password changed")
	}
	if n := e.count(t, "SELECT count(*) FROM sign_in_throttles WHERE account_id = ?", e.accountID); n != 1 {
		t.Errorf("%d throttle rows, want the one kept", n)
	}
	if s := e.session(t, sessionHash); !s.Live {
		t.Errorf("session revoked (%q), want live", s.RevokeReason)
	}
	if n := e.count(t, "SELECT count(*) FROM challenges WHERE purpose = 'reset_link' AND closed_at IS NULL"); n != 1 {
		t.Errorf("%d open links, want 1", n)
	}
	if got := e.resetEvents(t); len(got) != 0 {
		t.Errorf("events = %v, want none", got)
	}
	if n := len(e.notices(t, message.NoticePasswordChanged)); n != 0 {
		t.Errorf("%d password notices, want none", n)
	}
}

// failingNthDo fails its nth Do without running it, and passes every other through.
type failingNthDo struct {
	app.UnitOfWork
	n, calls int
}

var errInjected = errors.New("injected failure")

func (u *failingNthDo) Do(ctx context.Context, fn func(ctx context.Context) error) error {
	u.calls++
	if u.calls == u.n {
		return errInjected
	}
	return u.UnitOfWork.Do(ctx, fn)
}

// TestCompleteSMSRetryAfterChangeFailed checks the retry TDD-02 §6 allows: once the step-up code
// was consumed by a completion whose change then failed, a retry with the link token completes
// the reset without the code being checked again, and counts no try.
func TestCompleteSMSRetryAfterChangeFailed(t *testing.T) {
	t.Parallel()
	for name, retryCode := range map[string]func(code flow.Secret) flow.Secret{
		"same code":  func(code flow.Secret) flow.Secret { return code },
		"other code": otherCode,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, id, token, s := smsAccount(t)
			code := e.stepUpCode(t)
			d := e.deps
			d.UnitOfWork = &failingNthDo{UnitOfWork: e.deps.UnitOfWork, n: 2} // verifySMS, then the change
			failing, err := app.NewRecovery(d, e.opts)
			if err != nil {
				t.Fatal(err)
			}
			err = failing.Complete(t.Context(), app.CompleteReset{FlowID: s.FlowID, Token: token,
				NewPassword: []byte(newPassword), Code: code, IP: mfaIP})
			if !errors.Is(err, errInjected) {
				t.Fatalf("Complete = %v, want the injected failure", err)
			}
			if n := e.count(t, "SELECT count(*) FROM challenges WHERE purpose = 'reset_step_up' AND consumed_at IS NOT NULL"); n != 1 {
				t.Fatalf("%d consumed step-ups, want 1", n)
			}
			if err := e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, retryCode(code)); err != nil {
				t.Fatal(err)
			}
			if got := e.passwordHash(t, id); got != "phc:"+newPassword {
				t.Errorf("hash = %q, want the new password's", got)
			}
			if n := e.count(t, "SELECT attempts FROM challenges WHERE purpose = 'reset_step_up'"); n != 1 {
				t.Errorf("step-up attempts = %d, want the one try that matched", n)
			}
		})
	}
}

// TestCompleteSMSAttemptsLeft checks the attempts_left of a wrong step-up code: the fewer of the
// challenge's (3 tries) and the flow's (L-10, 5 tries).
func TestCompleteSMSAttemptsLeft(t *testing.T) {
	t.Parallel()
	t.Run("challenge", func(t *testing.T) {
		t.Parallel()
		e, _, token, s := smsAccount(t)
		bad := otherCode(e.stepUpCode(t))
		for _, want := range []int{2, 1} {
			de := asCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, bad), domain.CodeCodeInvalid)
			if de.AttemptsLeft == nil || *de.AttemptsLeft != want {
				t.Errorf("attempts_left = %v, want %d", de.AttemptsLeft, want)
			}
		}
	})
	t.Run("flow", func(t *testing.T) {
		t.Parallel()
		e, _, token, s := smsAccount(t)
		bad := otherCode(e.stepUpCode(t))
		e.exec(t, "UPDATE flows SET attempts = 3 WHERE id = ?", s.FlowID)
		de := asCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, bad), domain.CodeCodeInvalid)
		if de.AttemptsLeft == nil || *de.AttemptsLeft != 1 {
			t.Errorf("attempts_left = %v, want the flow's 1", de.AttemptsLeft)
		}
	})
}

// TestCompleteSMSFactorLimit checks L-11 on the step-up code: a wrong code counts against the
// account; at the limit the code is refused before it is tried; and a last try that reaches the
// limit answers RATE_LIMITED, with its wait, rather than CHALLENGE_CLOSED.
func TestCompleteSMSFactorLimit(t *testing.T) {
	t.Parallel()
	t.Run("counts", func(t *testing.T) {
		t.Parallel()
		e, id, token, s := smsAccount(t)
		wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, otherCode(e.stepUpCode(t))),
			domain.CodeCodeInvalid)
		if n := e.count(t, "SELECT factor_failures FROM accounts WHERE id = ?", id); n != 1 {
			t.Errorf("factor_failures = %d, want 1", n)
		}
	})
	t.Run("at the limit", func(t *testing.T) {
		t.Parallel()
		e, id, token, s := smsAccount(t)
		e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", id)
		wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, e.stepUpCode(t)), domain.CodeRateLimited)
		if n := e.count(t, "SELECT attempts FROM challenges WHERE purpose = 'reset_step_up'"); n != 0 {
			t.Errorf("step-up attempts = %d, want none", n)
		}
	})
	t.Run("last try reaches it", func(t *testing.T) {
		t.Parallel()
		e, id, token, s := smsAccount(t)
		bad := otherCode(e.stepUpCode(t))
		for range 2 {
			wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, bad), domain.CodeCodeInvalid)
		}
		// Other requests fail between this one's check and its count: the count takes it past L-11.
		sfDeps := e.sfDeps
		sfDeps.UnitOfWork = &beforeFirstDo{UnitOfWork: e.sfDeps.UnitOfWork, before: func() {
			e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", id)
		}}
		factors, err := app.NewSecondFactor(sfDeps, e.sfOpts)
		if err != nil {
			t.Fatal(err)
		}
		d := e.deps
		d.Factors = factors
		rec, err := app.NewRecovery(d, e.opts)
		if err != nil {
			t.Fatal(err)
		}
		err = rec.Complete(t.Context(), app.CompleteReset{FlowID: s.FlowID, Token: token, NewPassword: []byte(newPassword),
			Code: bad, IP: mfaIP})
		de := asCode(t, err, domain.CodeRateLimited)
		if de.RetryAfter <= 0 {
			t.Errorf("retry after = %v, want > 0", de.RetryAfter)
		}
	})
}

// beforeFirstDo runs before once, ahead of its first Do.
type beforeFirstDo struct {
	app.UnitOfWork
	before func()
}

func (u *beforeFirstDo) Do(ctx context.Context, fn func(ctx context.Context) error) error {
	if u.before != nil {
		u.before()
		u.before = nil
	}
	return u.UnitOfWork.Do(ctx, fn)
}

// TestStartSendIPRefused checks L-8 on the step-up send: past the per-IP send window, start
// answers RATE_LIMITED, opens no step-up and leaves the reset unstarted.
func TestStartSendIPRefused(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t, withStepUp, func(_ *app.RecoveryOptions, rules map[app.Rule]app.RateLimit) {
		rules[app.RuleSendIP] = app.RateLimit{Limit: 1, Window: time.Hour} // the request's send takes it
	})
	e.addPhone(t, e.newAccount(t, "plain@example.org", false), recoveryPhone, true)
	token := e.link(t, "plain@example.org")
	_, err := e.start(t, token)
	wantCode(t, err, domain.CodeRateLimited)
	if n := e.count(t, "SELECT count(*) FROM challenges WHERE purpose = 'reset_step_up'"); n != 0 {
		t.Errorf("%d step-up challenges, want none", n)
	}
	var flowID uuid.UUID
	if err := e.su.QueryRowContext(t.Context(), "SELECT id FROM flows WHERE kind = 'password_reset'").Scan(&flowID); err != nil {
		t.Fatal(err)
	}
	wantCode(t, e.complete(t, flowID, token, newPassword, app.SecondFactorValue{}, nil), domain.CodeChallengeClosed)
}

// TestCompleteAuditAndEvent checks what a completion records: the audit's second factor, the
// sessions revoked and no notice_skipped when the notice is written, and an event the contract
// accepts.
func TestCompleteAuditAndEvent(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	e.addSession(t, e.accountID)
	e.addSession(t, e.accountID)
	token, s := e.started(t, mfaEmail)
	if err := e.complete(t, s.FlowID, token, newPassword, totpValue(e.totpNow()), nil); err != nil {
		t.Fatal(err)
	}
	audits := e.auditDetails(t, "password_reset.complete")
	if len(audits) != 1 {
		t.Fatalf("%d completion audits, want 1", len(audits))
	}
	d := audits[0]
	if d["second_factor"] != "totp" || d["sessions_revoked"] != float64(2) || d["notice_skipped"] != nil {
		t.Errorf("audit details = %v, want second_factor totp, sessions_revoked 2, no notice_skipped", d)
	}
	if starts := e.auditDetails(t, "password_reset.start"); len(starts) != 1 || starts[0]["proof"] != "totp" {
		t.Errorf("start audits = %v, want one with proof totp", starts)
	}
	if n := e.checkResetEvents(t); n != 1 {
		t.Errorf("%d events, want 1", n)
	}
}

// TestResetFactorsInContract checks that every second_factor a reset may emit is one the
// contract's account.password_reset accepts.
func TestResetFactorsInContract(t *testing.T) {
	t.Parallel()
	v := eventtest.New(t)
	account := uuid.MustParse("0192f1c4-0000-7000-8000-000000000001")
	for _, f := range app.ResetFactors() {
		data, err := json.Marshal(app.PasswordReset{AccountID: account, SecondFactor: f, Actor: app.AccountActor(account)})
		if err != nil {
			t.Fatal(err)
		}
		msg, err := amqp.Envelope(app.EventRow{ID: account, Type: app.EventPasswordReset, AccountID: account,
			AccountVersion: 1, Time: time.Now(), Data: data}, "/auth1", 1)
		if err != nil {
			t.Fatal(err)
		}
		v.Check(t, msg.Body)
	}
}

// TestCompleteMissesAfterStart checks I-20 at completion: an account that may no longer reset
// after start, or a completion over L-12, is refused before anything is counted.
func TestCompleteMissesAfterStart(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"deleted", "pending"} {
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			e := newRecoveryEnv(t)
			e.newAccount(t, "plain@example.org", false)
			token, s := e.started(t, "plain@example.org")
			e.exec(t, "UPDATE accounts SET status = ? WHERE id = (SELECT account_id FROM flows WHERE id = ?)", status, s.FlowID)
			wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, nil), domain.CodeChallengeClosed)
		})
	}
	t.Run("verify ip", func(t *testing.T) {
		t.Parallel()
		e := newRecoveryEnv(t, func(_ *app.RecoveryOptions, rules map[app.Rule]app.RateLimit) {
			rules[app.RuleVerifyIP] = app.RateLimit{Limit: 1, Window: time.Hour} // start takes it
		})
		e.newAccount(t, "plain@example.org", false)
		token, s := e.started(t, "plain@example.org")
		wantCode(t, e.complete(t, s.FlowID, token, newPassword, app.SecondFactorValue{}, nil), domain.CodeRateLimited)
		if n := e.count(t, "SELECT count(*) FROM flows WHERE id = ? AND completed_at IS NULL", s.FlowID); n != 1 {
			t.Error("the reset completed over L-12")
		}
	})
}

// TestCompleteBothFactors checks that a TOTP code and a recovery code together are refused as
// not allowed, not as a missing second factor.
func TestCompleteBothFactors(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	token, s := e.started(t, mfaEmail)
	de := asCode(t, e.complete(t, s.FlowID, token, newPassword,
		app.SecondFactorValue{TOTP: e.totpNow(), RecoveryCode: flow.Secret(mfaCodes[0])}, nil), domain.CodeValidationFailed)
	if len(de.Fields) != 1 || de.Fields[0] != (domain.FieldError{Field: "second_factor", Code: domain.FieldNotAllowed}) {
		t.Errorf("fields = %v, want second_factor not_allowed", de.Fields)
	}
}

// TestNewRecoveryRefusesEveryMissingDep checks that each dependency is required.
func TestNewRecoveryRefusesEveryMissingDep(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	rt := reflect.TypeFor[app.RecoveryDeps]()
	for i := range rt.NumField() {
		d := e.deps
		reflect.ValueOf(&d).Elem().Field(i).SetZero()
		if _, err := app.NewRecovery(d, e.opts); err == nil {
			t.Errorf("without %s: NewRecovery = nil error", rt.Field(i).Name)
		}
	}
}

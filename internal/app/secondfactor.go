package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/mfa"
)

// maxSkewSteps is the most TOTP drift configuration allows (TDD-08 §3.1: mfa.totp.skew_steps ≤ 2).
const maxSkewSteps = 2

// ErrSecondFactorValue is Verify's refusal of a value that does not hold exactly one factor: the
// caller's fault, never an answer.
var ErrSecondFactorValue = errors.New("second factor: exactly one of TOTP and recovery code must be set")

// SecondFactorDeps are the ports the second factor uses. Every field is required.
type SecondFactorDeps struct {
	UnitOfWork UnitOfWork
	Accounts   Accounts
	Flows      Flows
	MAC        MAC
	Notices    *Notices
	Metrics    Metrics
	Clock      Clock
}

// SecondFactorOptions are the second-factor settings from configuration.
type SecondFactorOptions struct {
	// SkewSteps is mfa.totp.skew_steps: 0 to 2.
	SkewSteps int
	// AttemptsPerFlow is mfa.attempts_per_flow (L-10): at least 1.
	AttemptsPerFlow int
	// Limit is rate_limits.factor_failures (L-11): a limit and a window above 0.
	Limit account.FactorLimit
}

// SecondFactorValue is a presented second factor: a TOTP code or a recovery code, exactly one
// set. It formats and logs as its kind only.
type SecondFactorValue struct {
	TOTP         flow.Secret
	RecoveryCode flow.Secret
}

// Kind is the factor the value holds: totp or recovery_code; empty when it holds none or both.
func (v SecondFactorValue) Kind() flow.SecondFactor {
	switch {
	case v.TOTP != nil && v.RecoveryCode == nil:
		return flow.SecondTOTP
	case v.RecoveryCode != nil && v.TOTP == nil:
		return flow.SecondRecoveryCode
	}
	return flow.SecondNone
}

// String describes the value by its kind.
func (v SecondFactorValue) String() string {
	return fmt.Sprintf("SecondFactorValue{kind: %s}", v.Kind())
}

// GoString is String.
func (v SecondFactorValue) GoString() string { return v.String() }

// Format writes String for every verb.
func (v SecondFactorValue) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, v.String()) }

// LogValue implements slog.LogValuer with String.
func (v SecondFactorValue) LogValue() slog.Value { return slog.StringValue(v.String()) }

// FactorFailure is what a wrong code counted: the account's failures in the L-11 window and, when
// they are past its limit, when the window started; for a flow, its attempts (L-10), whether this
// one closed it, and whether the flow was gone already (closed, expired or re-handled), so nothing
// was counted on it.
type FactorFailure struct {
	Count    int
	Since    time.Time
	Attempts int
	Closed   bool
	FlowGone bool
}

// SecondFactor verifies a TOTP code or a recovery code (TDD-03 §3) and counts the failures of
// TDD-07 §3. The sign-in's second step uses it, and so can every step that asks for the second
// factor again. Verify runs inside the caller's transaction, under its account lock; the caller
// of a wrong code rolls that back and calls Fail, whose transaction takes no account lock, so a
// failure moves no version (TDD-01 §4.2).
type SecondFactor struct {
	d SecondFactorDeps
	o SecondFactorOptions
}

// NewSecondFactor returns the second factor, or an error naming the missing dependencies or the
// bad option.
func NewSecondFactor(d SecondFactorDeps, o SecondFactorOptions) (*SecondFactor, error) {
	var missing []string
	for _, f := range []struct {
		name string
		nil  bool
	}{
		{"UnitOfWork", d.UnitOfWork == nil}, {"Accounts", d.Accounts == nil}, {"Flows", d.Flows == nil},
		{"MAC", d.MAC == nil}, {"Notices", d.Notices == nil}, {"Metrics", d.Metrics == nil}, {"Clock", d.Clock == nil},
	} {
		if f.nil {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("second factor: missing %s", strings.Join(missing, ", "))
	}
	if o.SkewSteps < 0 || o.SkewSteps > maxSkewSteps {
		return nil, fmt.Errorf("second factor: the TOTP skew must be 0 to %d steps", maxSkewSteps)
	}
	if o.AttemptsPerFlow < 1 {
		return nil, errors.New("second factor: the attempts per flow must be at least 1")
	}
	if o.Limit.Limit < 1 || o.Limit.Window <= 0 {
		return nil, errors.New("second factor: the failure limit needs a limit and a window above 0")
	}
	return &SecondFactor{d: d, o: o}, nil
}

// Limited is L-11's check (TDD-07 §3): a RATE_LIMITED *domain.Error, retryable when the window
// ends, while a's failures are at the limit in a window still running; else nil. Callers check it
// before any code, on an unlocked read, and again under the account lock.
func (f *SecondFactor) Limited(a account.Account) error {
	now := f.d.Clock.Now()
	if !f.o.Limit.Reached(a, now) {
		return nil
	}
	return &domain.Error{Code: domain.CodeRateLimited, Detail: "too many wrong codes; try again later",
		RetryAfter: f.retryAfter(*a.FactorFailuresSince)}
}

// retryAfter is the rest, in whole seconds, of the L-11 window that started at since; the whole
// window when since is unknown. The window starts at the database's now(); a replica's clock
// ahead of it must not ask for more than the window, nor one behind it for nothing.
func (f *SecondFactor) retryAfter(since time.Time) time.Duration {
	if since.IsZero() {
		return f.o.Limit.Window
	}
	return min(max(ceilSecond(since.Add(f.o.Limit.Window).Sub(f.d.Clock.Now())), time.Second), f.o.Limit.Window)
}

// FactorPassed is a second factor that Verify passed; the zero value is none.
type FactorPassed struct {
	Kind flow.SecondFactor
	// left is how many recovery codes the account had unused once this one was used.
	left int
}

// Verify checks v against account a's factors, in the caller's transaction under its lock on a,
// and returns the factor passed, which the caller gives to NotifyUsed. A TOTP code passes when the confirmed factor's code of a step
// within the skew matches and that step is after the last accepted one (I-19), which it then
// becomes. A recovery code passes when, normalised, it is one of a's unused codes, which it then
// uses (I-18). Anything else is false, nil: a wrong code. A
// value holding no factor or both is ErrSecondFactorValue. A code that passes counts in
// auth1_second_factor_total once the transaction commits; the caller counts a wrong one with FailCode.
func (f *SecondFactor) Verify(ctx context.Context, a account.Account, v SecondFactorValue) (FactorPassed, bool, error) {
	p := FactorPassed{Kind: v.Kind()}
	var (
		ok  bool
		err error
	)
	switch p.Kind {
	case flow.SecondTOTP:
		ok, err = f.totp(ctx, a.ID, v.TOTP)
	case flow.SecondRecoveryCode:
		p.left, ok, err = f.recoveryCode(ctx, a.ID, v.RecoveryCode)
	default:
		err = ErrSecondFactorValue
	}
	if err != nil || !ok {
		return FactorPassed{}, false, err
	}
	AfterCommit(ctx, func(ctx context.Context) { f.d.Metrics.SecondFactor(ctx, p.Kind, true) })
	return p, true, nil
}

// NotifyUsed sends a the recovery-codes notice after p, a recovery code; after any other factor it
// sends nothing. It is apart from Verify because a notice by SMS locks the SMS budget, which comes
// last (G-5): a caller whose Verify passed calls it in the same transaction, after its own sends.
// It returns why no notice went, for the audit.
func (f *SecondFactor) NotifyUsed(ctx context.Context, a account.Account, p FactorPassed) (NoticeSkip, error) {
	if p.Kind != flow.SecondRecoveryCode {
		return "", nil
	}
	return f.d.Notices.Send(ctx, a, Notice{Purpose: message.NoticeRecoveryCodes,
		Variables: map[string]any{"change": "used", "remaining_codes": p.left}})
}

// totp verifies a TOTP code (TDD-03 §3.1).
func (f *SecondFactor) totp(ctx context.Context, accountID uuid.UUID, code flow.Secret) (bool, error) {
	factor, err := f.d.Accounts.TOTPFactor(ctx, accountID)
	if hasCode(err, domain.CodeNotFound) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	defer clear(factor.Secret)
	if factor.ConfirmedAt == nil {
		return false, nil
	}
	step, ok := mfa.Match(factor.Secret, code, f.d.Clock.Now(), f.o.SkewSteps)
	if !ok {
		return false, nil
	}
	return f.d.Accounts.AcceptTOTPStep(ctx, accountID, step)
}

// recoveryCode verifies a recovery code (TDD-03 §3.2) and, when it passes, returns how many are left.
func (f *SecondFactor) recoveryCode(ctx context.Context, accountID uuid.UUID, code flow.Secret) (left int, ok bool, err error) {
	norm, ok := mfa.NormaliseRecoveryCode(code)
	if !ok {
		return 0, false, nil
	}
	mac := f.d.MAC.RecoveryCode(accountID, norm)
	clear(norm)
	used, err := f.d.Accounts.UseRecoveryCode(ctx, accountID, mac)
	if err != nil || !used {
		return 0, false, err
	}
	left, err = f.d.Accounts.UnusedRecoveryCodes(ctx, accountID)
	return left, err == nil, err
}

// Fail counts a wrong code (TDD-07 §3) in a transaction of its own that takes no account lock:
// the account's failure (L-11) and, when fl is not nil, the flow's attempt (L-10), which closes
// it at mfa.attempts_per_flow. The caller runs it after its verifying transaction rolled back. It
// counts even when the request has ended.
func (f *SecondFactor) Fail(ctx context.Context, accountID uuid.UUID, fl *flow.Flow) (FactorFailure, error) {
	ctx, cancel := outlive(ctx)
	defer cancel()
	var out FactorFailure
	err := f.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		n, err := f.d.Accounts.FailFactor(ctx, accountID, f.o.Limit.Window)
		if err != nil {
			return err
		}
		out = FactorFailure{Count: n}
		if n > f.o.Limit.Limit {
			a, err := f.d.Accounts.Get(ctx, accountID) // the row as this transaction updated it
			if err != nil {
				return err
			}
			if a.FactorFailuresSince != nil {
				out.Since = *a.FactorFailuresSince
			}
		}
		if fl == nil {
			return nil
		}
		attempts, closed, ok, err := f.d.Flows.FailAttempt(ctx, *fl, f.o.AttemptsPerFlow)
		out.Attempts, out.Closed, out.FlowGone = attempts, closed, !ok
		return err
	})
	if err != nil {
		return FactorFailure{}, fmt.Errorf("count second-factor failure: %w", err)
	}
	return out, nil
}

// FailCode is Fail for a TOTP or recovery code that Verify refused, of kind, which it also counts in
// auth1_second_factor_total. A missing factor, a code by SMS and one that confirms a new factor are
// not second factors checked: Fail alone.
func (f *SecondFactor) FailCode(ctx context.Context, accountID uuid.UUID, fl *flow.Flow, kind flow.SecondFactor) (FactorFailure, error) {
	out, err := f.Fail(ctx, accountID, fl)
	if err == nil {
		f.d.Metrics.SecondFactor(ctx, kind, false)
	}
	return out, err
}

// Answer is the refusal of a wrong code, given what Fail counted: CHALLENGE_CLOSED when the flow
// closed now or was gone (I-20); RATE_LIMITED, retryable when the window ends (as Limited answers;
// the whole window when its start is unknown), when this failure took the account past L-11 (a
// request that passed the check while others failed); else CODE_INVALID, with the attempts the
// flow has left when inFlow.
func (f *SecondFactor) Answer(failure FactorFailure, inFlow bool) error {
	switch {
	case inFlow && (failure.Closed || failure.FlowGone):
		return challengeClosed()
	case failure.Count > f.o.Limit.Limit:
		return &domain.Error{Code: domain.CodeRateLimited, Detail: "too many wrong codes; try again later",
			RetryAfter: f.retryAfter(failure.Since)}
	}
	e := &domain.Error{Code: domain.CodeCodeInvalid, Detail: "the code is wrong"}
	if inFlow {
		left := max(f.o.AttemptsPerFlow-failure.Attempts, 0)
		e.AttemptsLeft = &left
	}
	return e
}

package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// auditSignInSecondFactor is the audit action of a refused second step.
const auditSignInSecondFactor = "sign_in.second_factor"

// errWrongCode rolls back the verifying transaction of a wrong code, whose failure is then
// counted in a transaction of its own.
var errWrongCode = errors.New("sign-in: wrong second-factor code")

// SignInSecondFactor is the second step of a sign-in (POST /v1/sessions/mfa). It formats and logs
// as its factor's kind only: never the handle, the code or the cookie.
type SignInSecondFactor struct {
	Handle flow.Secret
	Value  SecondFactorValue
	// RefreshCookie is the request's refresh cookie, if any: its session ends when this request
	// completes the sign-in (TDD-04 §2).
	RefreshCookie session.Secret
	UserAgent     string
	Origin        string // the request's Origin header, empty when absent (TDD-04 §4.2)
	IP            netip.Addr
}

// String describes the request without its secrets.
func (c SignInSecondFactor) String() string {
	return fmt.Sprintf("SignInSecondFactor{kind: %s}", c.Value.Kind())
}

// GoString is String.
func (c SignInSecondFactor) GoString() string { return c.String() }

// Format writes String for every verb.
func (c SignInSecondFactor) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c SignInSecondFactor) LogValue() slog.Value { return slog.StringValue(c.String()) }

// SecondFactor completes a sign-in waiting at its second factor (TDD-02 §5.1, TDD-03 §3.3, §3.4).
// In order: L-12, counted first; the flow by its handle, which must be an open sign_in flow at
// second_factor, else the same CHALLENGE_CLOSED (I-20); L-11 on an unlocked read, refusing before
// any code is checked. Then one transaction locks the account and the flow (G-5), checks L-11
// again, decides the sign-in again on the account's status and roles, verifies the code and
// completes the sign-in. A wrong code rolls that back; its failure
// is counted without the account lock (TDD-07 §3), and the answer is CODE_INVALID with the
// attempts left, CHALLENGE_CLOSED once the flow has closed, or RATE_LIMITED when the failure
// took the account past L-11. Refusals are audited outside any transaction, without a value.
func (s *SignIn) SecondFactor(ctx context.Context, cmd SignInSecondFactor) (_ SignedIn, refusal error) {
	const op = "sign-in second factor"
	ua := userAgent(cmd.UserAgent)
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditSignInSecondFactor, IP: cmd.IP, UserAgent: ua,
		Details: map[string]any{"factor": string(cmd.Value.Kind())}}
	if cmd.Value.Kind() == flow.SecondNone {
		return SignedIn{}, invalidField("second_factor", domain.FieldRequired)
	}
	if err := s.d.Limits.CheckIP(ctx, RuleVerifyIP, cmd.IP); err != nil {
		return SignedIn{}, err // not audited: the per-IP limits bound the volume, not audit rows
	}
	h := sha256.Sum256(cmd.Handle)
	f, err := s.d.Flows.FindByHandle(ctx, h[:])
	if hasCode(err, domain.CodeChallengeClosed) {
		return SignedIn{}, s.fail(ctx, entry, op, err)
	} else if err != nil {
		return SignedIn{}, fmt.Errorf("%s: %w", op, err)
	}
	st, ok := f.State.(flow.SignInState)
	if f.Kind != flow.KindSignIn || !ok || st.Step != flow.StepSecondFactor {
		return SignedIn{}, s.fail(ctx, entry, op, challengeClosed())
	}
	entry.AccountID, entry.ClientID = f.AccountID, f.ClientID
	entry.Details["flow_id"], entry.Details["kind"] = f.ID.String(), string(f.Kind)
	if err := s.o.Origins.Check(f.ClientID, cmd.Origin); err != nil {
		return SignedIn{}, s.fail(ctx, entry, op, err)
	}
	c, ok := s.o.Clients[f.ClientID]
	if !ok {
		return SignedIn{}, fmt.Errorf("%s: client %q is not configured", op, f.ClientID)
	}
	defer func() { s.countRefusal(ctx, c.ID, flow.StepSecondFactor, refusal) }()
	a, err := s.d.Accounts.Get(ctx, f.AccountID)
	if hasCode(err, domain.CodeNotFound) {
		return SignedIn{}, s.fail(ctx, entry, op, challengeClosed())
	} else if err != nil {
		return SignedIn{}, fmt.Errorf("%s: %w", op, err)
	}
	if err := s.d.Factors.Limited(a); err != nil {
		return SignedIn{}, s.fail(ctx, entry, op, err)
	}

	var (
		out    SignedIn
		answer error
	)
	err = s.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		la, err := s.d.Accounts.GetForUpdate(ctx, f.AccountID)
		if hasCode(err, domain.CodeNotFound) {
			answer = challengeClosed()
			return nil
		} else if err != nil {
			return err
		}
		lf, err := s.d.Flows.LockFlow(ctx, f)
		if hasCode(err, domain.CodeChallengeClosed) {
			answer = challengeClosed() // closed, expired or re-handled since it was found
			return nil
		} else if err != nil {
			return err
		}
		if answer = s.d.Factors.Limited(la); answer != nil {
			return nil //nolint:nilerr // a refusal under the lock: answered after the transaction
		}
		// The status or roles may have changed since the first step: refuse before any code is
		// checked, so the refusal is audited and nothing is counted or used.
		if answer, err = s.decide(ctx, la, c); err != nil || answer != nil {
			return err
		}
		second, passed, err := s.d.Factors.Verify(ctx, la, cmd.Value)
		if err != nil {
			return err
		}
		if !passed {
			return errWrongCode
		}
		out, err = s.Complete(ctx, Completion{Account: la, ClientID: c.ID, Flow: &lf, First: st.FirstFactor,
			Second: second, DeviceID: st.DeviceID, RefreshCookie: cmd.RefreshCookie, UserAgent: cmd.UserAgent, IP: cmd.IP})
		return err
	})
	if err == errWrongCode { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		failure, ferr := s.d.Factors.FailCode(ctx, f.AccountID, &f, cmd.Value.Kind())
		if ferr != nil {
			return SignedIn{}, fmt.Errorf("%s: %w", op, ferr)
		}
		return SignedIn{}, s.fail(ctx, entry, op, s.d.Factors.Answer(failure, true))
	}
	if err := s.settle(ctx, entry, op, err, answer); err != nil {
		return SignedIn{}, err
	}
	s.countSignedIn(ctx, c.ID, flow.StepSecondFactor, out)
	return out, nil
}

package app

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"maps"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
)

// PhoneCode is the code sent to the new number of a phone change
// (POST /v1/me/phone-changes/{flowId}/verify). It formats and logs as its flow only.
type PhoneCode struct {
	FlowID uuid.UUID
	Handle flow.Secret
	Code   flow.Secret
	Meta   RequestMeta
}

// String describes the command by its flow.
func (c PhoneCode) String() string { return fmt.Sprintf("PhoneCode{flow: %s}", c.FlowID) }

// GoString is String.
func (c PhoneCode) GoString() string { return c.String() }

// Format writes String for every verb.
func (c PhoneCode) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c PhoneCode) LogValue() slog.Value { return slog.StringValue(c.String()) }

// PhoneResend asks for a phone change's code again
// (POST /v1/me/phone-changes/{flowId}/resend). It formats and logs as its flow only.
type PhoneResend struct {
	FlowID uuid.UUID
	Handle flow.Secret
	Meta   RequestMeta
}

// String describes the command by its flow.
func (c PhoneResend) String() string { return fmt.Sprintf("PhoneResend{flow: %s}", c.FlowID) }

// GoString is String.
func (c PhoneResend) GoString() string { return c.String() }

// Format writes String for every verb.
func (c PhoneResend) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c PhoneResend) LogValue() slog.Value { return slog.StringValue(c.String()) }

// StartPhone reauthenticates the caller and starts a change of their phone, or the addition of one
// to an account with none (TDD-02 §7.3, POST /v1/me/phone-changes): it opens a phone_change flow,
// cancelling an earlier one, and sends a code to the new number. The checks before the password,
// and those after the second factor, are StartEmail's; a refused send rolls everything back. The
// current phone stays until VerifyPhone commits.
func (c *IdentifierChange) StartPhone(ctx context.Context, cur CurrentSession, cmd StartChange) (ChangeStarted, error) {
	const op = auditPhoneChangeStart
	phone := identifier.Phone{}
	value, audited, err := c.newValue(ctx, cur, cmd, phone.Name(), 1)
	if err != nil {
		if !audited {
			return ChangeStarted{}, err
		}
		return ChangeStarted{}, refuse(ctx, c.d.Audit, c.d.Logger, callerEntry(cur, cmd.Meta, op), op, err)
	}
	passed, err := c.d.Reauth.Password(ctx, ReauthRequest{Current: cur, Proof: cmd.Proof, Meta: cmd.Meta, Action: op})
	if err != nil {
		return ChangeStarted{}, err
	}
	handle, err := flow.NewHandle(c.d.Rand)
	if err != nil {
		return ChangeStarted{}, fmt.Errorf("%s: %w", op, err)
	}
	h := sha256.Sum256(handle)
	out := ChangeStarted{FlowID: c.d.IDs.New(), Handle: handle, ExpiresAt: c.d.Clock.Now().Add(c.o.PhoneFlowTTL)}
	err = c.d.Reauth.Do(ctx, passed, func(ctx context.Context, in Reauthenticated) (answer, err error) {
		current, err := c.current(ctx, in.Account.ID, phone.Name())
		if err != nil {
			return nil, err
		}
		if answer, err := c.available(ctx, phone.Name(), value, "new_phone", current); err != nil || answer != nil {
			return answer, err
		}
		if err := c.d.Flows.Open(ctx, flow.NewFlow{ID: out.FlowID, Kind: flow.KindPhoneChange, AccountID: in.Account.ID,
			ClientID: in.Current.ClientID, HandleHash: h[:], State: flow.PhoneChangeState{}, ExpiresAt: out.ExpiresAt}); err != nil {
			return nil, err
		}
		in.Details["flow_id"], in.Details["kind"] = out.FlowID.String(), string(flow.KindPhoneChange)
		ch, err := c.d.Challenges.OpenPhoneChange(ctx, out.FlowID, value)
		if err != nil {
			return nil, err
		}
		return sendRefusal(c.sendPhoneCode(ctx, in.Account, ch, value))
	})
	if err != nil {
		return ChangeStarted{}, err
	}
	return out, nil
}

// sendPhoneCode sends the open phone_change challenge ch to value, the new number.
func (c *IdentifierChange) sendPhoneCode(ctx context.Context, a account.Account, ch flow.ChallengeRecord, value string) error {
	phone := identifier.Phone{}
	return c.d.Challenges.SendAll(ctx, []Addressed{{Type: phone.Name(), Value: value, Channel: phone.Channel(),
		Outgoing: Outgoing{Account: a, Challenge: ch}}})
}

// VerifyPhone verifies the code and applies the change (TDD-02 §7.3 step 2). In order: the Origin;
// L-12; the flow, which must be a phone change of the caller's account, else CHALLENGE_CLOSED
// (I-20); the account's status; L-11. Then one transaction locks the account, the flow and its codes
// (G-5), checks the status, the caller's session and L-11 again, and tries the code. A wrong try
// commits (I-4) and then counts on the flow (L-10) and the account (L-11). The right one applies the
// change; IDENTIFIER_TAKEN keeps the old phone, uses the code and ends the flow. Any live session of
// the account may verify: the handle proves the start, which reauthenticated.
func (c *IdentifierChange) VerifyPhone(ctx context.Context, cur CurrentSession, cmd PhoneCode) error {
	const op = auditPhoneChangeVerify
	entry := callerEntry(cur, cmd.Meta, op)
	fail := func(err error) error { return refuse(ctx, c.d.Audit, c.d.Logger, entry, op, err) }
	if err := c.d.Reauth.checkOrigin(cur, cmd.Meta); err != nil {
		return fail(err)
	}
	if err := c.d.Limits.CheckIP(ctx, RuleVerifyIP, cmd.Meta.IP); err != nil {
		return err // not audited: the per-IP limits bound the volume, not audit rows
	}
	f, a, err := c.findPhoneChange(ctx, cur, cmd.FlowID, cmd.Handle)
	if err != nil {
		return fail(err)
	}
	entry.Details["flow_id"], entry.Details["kind"] = f.ID.String(), string(f.Kind)
	if err := c.d.Factors.Limited(a); err != nil {
		return fail(err)
	}
	var (
		answer error
		try    otpTry
	)
	err = c.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		a, lf, ch, refusal, err := c.lockPhoneChange(ctx, cur, f)
		if err != nil {
			return err
		}
		if refusal == nil {
			refusal = c.d.Factors.Limited(a)
		}
		if refusal != nil {
			answer = refusal
			return errRefused
		}
		if try, err = tryOTP(ctx, c.d.Flows, c.d.MAC, ch, cmd.Code, c.d.Clock.Now()); err != nil {
			return err
		}
		if try.closed {
			answer = challengeClosed()
			return errRefused
		}
		if try.wrong {
			return nil // commit: the try counts (I-4)
		}
		value, err := c.d.Flows.ChallengeTarget(ctx, ch.ID)
		if err != nil {
			return err
		}
		done := callerEntry(cur, cmd.Meta, op)
		maps.Copy(done.Details, entry.Details)
		// A taken value commits: the code is used and the flow ended.
		if answer, err = c.finish(ctx, a, lf, (identifier.Phone{}).Name(), value, AccountActor(a.ID), done.Details); err != nil || answer != nil {
			return err
		}
		return c.d.Audit.Write(ctx, done)
	})
	if err != nil && err != errRefused { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		return fmt.Errorf("%s: %w", op, err)
	}
	if try.wrong {
		if answer, err = c.d.Factors.wrongOTP(ctx, f, try.left); err != nil {
			return fmt.Errorf("%s: %w", op, err)
		}
	}
	if answer != nil {
		return fail(answer)
	}
	return nil
}

// ResendPhone sends the code of a phone change again (TDD-02 §2.4, §7.3 step 3): the open one, at
// most once per otp.resend_after, or a new one to the same number once it expired or the cooldown
// after its tries passed. L-8 counts the request; the session and the flow are checked as
// VerifyPhone checks them, and L-7 and L-9 apply to the send. A refused send rolls the step back.
func (c *IdentifierChange) ResendPhone(ctx context.Context, cur CurrentSession, cmd PhoneResend) error {
	const op = auditPhoneChangeResend
	entry := callerEntry(cur, cmd.Meta, op)
	fail := func(err error) error { return refuse(ctx, c.d.Audit, c.d.Logger, entry, op, err) }
	if err := c.d.Reauth.checkOrigin(cur, cmd.Meta); err != nil {
		return fail(err)
	}
	if err := c.d.Limits.CheckIP(ctx, RuleSendIP, cmd.Meta.IP); err != nil {
		return err // not audited, as above
	}
	f, _, err := c.findPhoneChange(ctx, cur, cmd.FlowID, cmd.Handle)
	if err != nil {
		return fail(err)
	}
	entry.Details["flow_id"], entry.Details["kind"] = f.ID.String(), string(f.Kind)
	var answer error
	err = c.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		a, lf, ch, refusal, err := c.lockPhoneChange(ctx, cur, f)
		if err != nil {
			return err
		}
		var decision flow.Resend
		if refusal == nil {
			decision = flow.DecideResend(ch.Challenge, c.d.Clock.Now(), c.d.Challenges.ResendRules())
			refusal = decision.Err()
		}
		if refusal != nil {
			answer = refusal
			return errRefused
		}
		value, err := c.d.Flows.ChallengeTarget(ctx, ch.ID)
		if err != nil {
			return err
		}
		if decision.Outcome == flow.NewChallenge {
			if ch.ClosedAt == nil {
				if _, err := c.d.Flows.CloseChallenge(ctx, ch.ID, false); err != nil {
					return err
				}
			}
			if ch, err = c.d.Challenges.OpenPhoneChange(ctx, lf.ID, value); err != nil {
				return err
			}
		}
		if answer, err = sendRefusal(c.sendPhoneCode(ctx, a, ch, value)); err != nil {
			return err
		} else if answer != nil {
			return errRefused
		}
		return c.d.Audit.Write(ctx, entry)
	})
	if err != nil && err != errRefused { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		return fmt.Errorf("%s: %w", op, err)
	}
	if answer != nil {
		return fail(answer)
	}
	return nil
}

// findPhoneChange returns the open phone change under the id and handle, and its account, locking
// neither. A flow that is not a phone change of the caller's account is CHALLENGE_CLOSED (I-20),
// and an account without full access is refused.
func (c *IdentifierChange) findPhoneChange(ctx context.Context, cur CurrentSession, flowID uuid.UUID, handle flow.Secret) (flow.Flow, account.Account, error) {
	h := sha256.Sum256(handle)
	f, err := c.d.Flows.Find(ctx, flowID, h[:])
	if err != nil {
		return flow.Flow{}, account.Account{}, err
	}
	if f.Kind != flow.KindPhoneChange || f.AccountID != cur.AccountID {
		return flow.Flow{}, account.Account{}, challengeClosed()
	}
	a, err := c.d.Accounts.Get(ctx, cur.AccountID)
	if hasCode(err, domain.CodeNotFound) {
		return flow.Flow{}, account.Account{}, tokenInvalid() // purged since the middleware's check
	} else if err != nil {
		return flow.Flow{}, account.Account{}, err
	}
	return f, a, fullAccess(a.Status)
}

// lockPhoneChange locks the caller's account, checking it and the session again, then the flow f
// and its codes (G-5), and returns the newest code, open or closed. refusal is why the step cannot
// go on.
func (c *IdentifierChange) lockPhoneChange(ctx context.Context, cur CurrentSession, f flow.Flow) (a account.Account, lf flow.Flow, ch flow.ChallengeRecord, refusal, err error) {
	a, refusal, err = c.d.Reauth.lockCaller(ctx, cur)
	if err != nil || refusal != nil {
		return a, lf, ch, refusal, err
	}
	lf, err = c.d.Flows.LockFlow(ctx, f)
	if hasCode(err, domain.CodeChallengeClosed) {
		return a, lf, ch, err, nil
	} else if err != nil {
		return a, lf, ch, nil, err
	}
	codes, err := c.d.Flows.LockChallenges(ctx, lf.ID)
	if err != nil {
		return a, lf, ch, nil, err
	}
	if len(codes) == 0 {
		return a, lf, ch, challengeClosed(), nil
	}
	return a, lf, codes[len(codes)-1], nil, nil // oldest first
}

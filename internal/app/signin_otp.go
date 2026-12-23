package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"time"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

const auditSignInOTPRequest = "sign_in.otp_request" // a request for a sign-in code

// RequestSignInOTP is a request for a sign-in code (POST /v1/sessions/otp). It formats and logs as
// its client and identifier type only: never the value.
type RequestSignInOTP struct {
	ClientID string
	Type     string
	Value    string // raw, as typed
	Origin   string // the request's Origin header, empty when absent (TDD-04 §4.2)
	IP       netip.Addr
}

// String describes the request without its value.
func (c RequestSignInOTP) String() string {
	return fmt.Sprintf("RequestSignInOTP{client: %s, type: %s}", c.ClientID, c.Type)
}

// GoString is String.
func (c RequestSignInOTP) GoString() string { return c.String() }

// Format writes String for every verb.
func (c RequestSignInOTP) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c RequestSignInOTP) LogValue() slog.Value { return slog.StringValue(c.String()) }

// OTPStarted answers every request for a sign-in code: a handle, which matches nothing unless a
// code was sent, and when the code stops working. It formats and logs without its handle.
type OTPStarted struct {
	Handle    flow.Secret
	ExpiresAt time.Time
}

// String describes the answer without its handle.
func (s OTPStarted) String() string {
	return fmt.Sprintf("OTPStarted{expires: %s}", s.ExpiresAt.Format(time.RFC3339))
}

// GoString is String.
func (s OTPStarted) GoString() string { return s.String() }

// Format writes String for every verb.
func (s OTPStarted) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

// LogValue implements slog.LogValuer with String.
func (s OTPStarted) LogValue() slog.Value { return slog.StringValue(s.String()) }

// Why a request for a sign-in code sent nothing, for the audit alone.
const (
	otpSkipIdentifier = "identifier" // no verified, current identifier holds the value
	otpSkipStatus     = "status"     // the account may not sign in (SDD §8.1)
	otpSkipRoles      = "roles"      // none of its roles is allowed on the client
	otpSkipLimit      = "send_limit" // L-7 or L-9
)

// errOTPSkip rolls back a request that sends nothing: it then opens nothing either, and moves no
// account version.
var errOTPSkip = errors.New("sign-in code: nothing sent")

// otpFactor returns how a sign-in code goes by channel ch, and the first factor it is.
func otpFactor(ch message.Channel) (flow.Method, flow.FirstFactor) {
	if ch == message.SMS {
		return flow.MethodSMSOTP, flow.FirstFactorSMS
	}
	return flow.MethodEmailCode, flow.FirstFactorEmail
}

// RequestOTP serves POST /v1/sessions/otp (TDD-02 §5.2 step 1). Before any lookup it checks the
// client, the Origin, that the client signs in by code and that its otp_channel reaches the
// identifier type, then L-2 and L-8. From there every answer is the same, a handle and the code's
// expiry, but for a store failure (I-20). A verified, current identifier of an account that may
// sign in on the client gets, in one transaction under the account lock, a sign_in flow at
// first_factor under that handle, with a sign_in challenge, sent. Anything else, a send refused by
// L-7 or L-9 included, opens and sends nothing, so a sign-in in progress stays as it was whoever
// asks again. Every value that normalises takes the address lock and counts its sends, and every
// request is audited, so neither tells a hit from a miss; a hit still does more work.
func (s *SignIn) RequestOTP(ctx context.Context, cmd RequestSignInOTP) (OTPStarted, error) {
	const op = "request sign-in code"
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditSignInOTPRequest, ClientID: cmd.ClientID, IP: cmd.IP}
	c, ok := s.o.Clients[cmd.ClientID]
	if !ok {
		return OTPStarted{}, s.fail(ctx, entry, op, invalidField("client_id", domain.FieldUnknown))
	}
	if err := s.o.Origins.Check(cmd.ClientID, cmd.Origin); err != nil {
		return OTPStarted{}, s.fail(ctx, entry, op, err)
	}
	if c.OTP == "" {
		return OTPStarted{}, s.fail(ctx, entry, op, invalidField("client_id", domain.FieldNotAllowed))
	}
	t, ok := s.d.Registry.Type(cmd.Type)
	if p, _ := s.d.Registry.Policy(cmd.Type); !ok || !p.SignIn || t.Channel() != c.OTP {
		return OTPStarted{}, s.fail(ctx, entry, op, invalidField("identifier.type", domain.FieldNotAllowed))
	}
	for _, rule := range []Rule{RuleSignInIP, RuleSendIP} {
		if err := s.d.Limits.CheckIP(ctx, rule, cmd.IP); err != nil {
			return OTPStarted{}, err // not audited: the per-IP limits bound the volume, not audit rows
		}
	}

	handle, err := flow.NewHandle(s.d.Rand)
	if err != nil {
		return OTPStarted{}, fmt.Errorf("%s: %w", op, err)
	}
	out := OTPStarted{Handle: handle, ExpiresAt: s.d.Clock.Now().Add(s.d.Challenges.OTPTTL())}
	skipped := otpSkipIdentifier
	if value, nerr := s.d.Registry.Normalise(cmd.Type, cmd.Value); nerr == nil {
		skipped, err = s.sendOTP(ctx, c, cmd.Type, value, handle, &entry)
		if err != nil {
			return OTPStarted{}, fmt.Errorf("%s: %w", op, err)
		}
	}
	if skipped != "" {
		entry.Outcome, entry.Details = OutcomeSuccess, map[string]any{"sent": false, "skipped": skipped}
		if err := s.d.Audit.Write(ctx, entry); err != nil {
			s.d.Logger.LogAttrs(ctx, slog.LevelError, "audit write failed", slog.String("action", entry.Action),
				slog.String("error", err.Error()))
		}
	}
	return out, nil
}

// sendOTP sends a sign-in code to the normalised value on a new flow under handle, auditing entry
// in its transaction, or returns why it sent none; entry then has the account, if any.
func (s *SignIn) sendOTP(ctx context.Context, c SignInClient, idType, value string, handle flow.Secret, entry *AuditEntry) (skipped string, err error) {
	// addressLock takes the address lock and counts the sends, as a send does (I-21), sending
	// nothing: a value that sends nothing waits for the same lock as one that does.
	addressLock := func(ctx context.Context) error {
		_, err := s.d.Challenges.SendBatch(ctx, idType, value, c.OTP, nil)
		return err
	}
	id, err := s.d.Accounts.FindVerified(ctx, idType, value)
	if hasCode(err, domain.CodeNotFound) {
		return otpSkipIdentifier, s.d.UnitOfWork.Do(ctx, addressLock)
	} else if err != nil {
		return "", err
	}
	entry.AccountID = id.AccountID
	err = s.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		// skip rolls back a request that sends nothing, after the address lock (G-5: last).
		skip := func(reason string) error {
			if err := addressLock(ctx); err != nil {
				return err
			}
			skipped = reason
			return errOTPSkip
		}
		a, err := s.d.Accounts.GetForUpdate(ctx, id.AccountID)
		if hasCode(err, domain.CodeNotFound) {
			return skip(otpSkipIdentifier) // purged since the lookup
		} else if err != nil {
			return err
		}
		if answer, err := s.decide(ctx, a, c); err != nil {
			return err
		} else if hasCode(answer, domain.CodeRoleNotPermitted) {
			return skip(otpSkipRoles)
		} else if answer != nil {
			return skip(otpSkipStatus)
		}
		cur, ok, err := currentVerified(ctx, s.d.Accounts, a.ID, id.ID)
		if err != nil {
			return err
		}
		if !ok {
			return skip(otpSkipIdentifier)
		}
		method, first := otpFactor(c.OTP)
		h := sha256.Sum256(handle)
		f := flow.NewFlow{ID: s.d.IDs.New(), Kind: flow.KindSignIn, AccountID: a.ID, ClientID: c.ID, HandleHash: h[:],
			State:     flow.SignInState{FirstFactor: first, Step: flow.StepFirstFactor},
			ExpiresAt: s.d.Clock.Now().Add(s.o.FlowTTL)}
		if err := s.d.Flows.Open(ctx, f); err != nil {
			return err
		}
		ch, err := s.d.Challenges.OpenSignIn(ctx, f.ID, cur, method)
		if err != nil {
			return err
		}
		err = s.d.Challenges.Send(ctx, a, ch, cur, c.OTP)
		if hasCode(err, domain.CodeResendTooSoon, domain.CodeRateLimited) {
			skipped = otpSkipLimit
			return errOTPSkip
		} else if err != nil {
			return err
		}
		entry.withFlow(flow.Flow{ID: f.ID, Kind: f.Kind, ClientID: f.ClientID})
		entry.Outcome, entry.Details["sent"] = OutcomeSuccess, true
		return s.d.Audit.Write(ctx, *entry)
	})
	if err == errOTPSkip { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		err = nil
	}
	return skipped, err
}

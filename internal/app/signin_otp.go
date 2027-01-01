package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// The audit actions of the sign-in by code. A code that completes the sign-in at once is audited as
// sign_in alone.
const (
	auditSignInOTPRequest = "sign_in.otp_request" // a request for a code
	auditSignInOTP        = "sign_in.otp"         // a code refused, or one that leads to a second step
)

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
	otpSkipBudget     = "sms_budget" // L-13, spent since the check before the lookup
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
// identifier type, then L-2, L-8, bot defence (RATE_LIMITED) and, for a code by SMS, that the
// hour's budget is not spent (UNAVAILABLE, L-13). From there every answer is the same, a handle and
// the code's expiry, but for a store failure (I-20). A verified, current identifier of an account that may
// sign in on the client gets, in one transaction under the account lock, a sign_in flow at
// first_factor under that handle, with a sign_in challenge, sent. Anything else, a send refused by
// L-7, L-9 or a budget spent meanwhile included, opens and sends nothing, so a sign-in in progress
// stays as it was whoever asks again. Every value that normalises takes the address lock and counts its sends, and every
// request is audited, or fails, so neither tells a hit from a miss; a hit still does more work.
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
	if err := checkBot(ctx, s.d.Bots, BotCheck{Action: BotSignInCode, ClientID: cmd.ClientID, Origin: cmd.Origin, IP: cmd.IP}); err != nil {
		return OTPStarted{}, s.fail(ctx, entry, op, err)
	}
	if err := s.d.Challenges.SMSAvailable(ctx, c.OTP); err != nil {
		return OTPStarted{}, s.fail(ctx, entry, op, err)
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
		// It fails the request, as it does one that sends: otherwise a 503 would tell a hit from a miss.
		// A caller that hung up does not lose the entry: a hit's is written with its send.
		actx, cancel := outlive(ctx)
		defer cancel()
		if err := s.d.Audit.Write(actx, entry); err != nil {
			return OTPStarted{}, fmt.Errorf("%s: %w", op, err)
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
		if refusedSend(err) {
			skipped = otpSkipLimit
			if errors.Is(err, ErrSMSBudgetSpent) {
				skipped = otpSkipBudget
			}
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

// Why a sign-in code did not sign in, for the audit's failed alone: the answer is one CODE_INVALID.
const (
	otpFailHandle     = "handle"     // it matches no open flow
	otpFailClient     = "client"     // the client is gone or no longer signs in by code
	otpFailStep       = "step"       // the handle is of another kind of flow or step
	otpFailOrigin     = "origin"     // the client does not admit the Origin
	otpFailCode       = "code"       // a wrong code
	otpFailClosed     = "closed"     // the code or flow is used, expired or out of tries
	otpFailIdentifier = "identifier" // the account no longer has the identifier
	otpFailAccount    = "account"    // the account is gone or closed
)

// VerifySignInOTP is a sign-in code to verify (POST /v1/sessions/otp/verify). It formats and logs
// without its handle, code or cookies.
type VerifySignInOTP struct {
	Handle       flow.Secret
	Code         flow.Secret
	DeviceCookie string // the __Host-auth1_dev cookie's value, if any
	// RefreshCookie is the request's refresh cookie, if any: its session ends when this request
	// completes the sign-in (TDD-04 §2).
	RefreshCookie session.Secret
	UserAgent     string
	Origin        string // the request's Origin header, empty when absent (TDD-04 §4.2)
	IP            netip.Addr
}

// String names the request alone.
func (c VerifySignInOTP) String() string { return "VerifySignInOTP{…}" }

// GoString is String.
func (c VerifySignInOTP) GoString() string { return c.String() }

// Format writes String for every verb.
func (c VerifySignInOTP) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c VerifySignInOTP) LogValue() slog.Value { return slog.StringValue(c.String()) }

// VerifyOTP serves POST /v1/sessions/otp/verify (TDD-02 §5.2 step 2). After L-12, everything that
// does not sign in answers the same CODE_INVALID, without attempts_left, so that no answer tells a
// real handle from a made-up one (I-20): a wrong, exhausted, expired or used code, a handle unknown
// or of another step or kind, an Origin the flow's client does not admit, a client that no longer
// signs in by code, an identifier or account no longer there. The code is tried under the account,
// flow and challenge locks, and a wrong try commits (I-4). It counts in neither L-10 nor L-11:
// anyone can ask for a code, so a stranger could lock the owner's second factor (SDD D-17).
//
// On the right code AfterFirstFactor decides, in the same transaction, on the account as it is now.
// Its refusal, ACCOUNT_RESTRICTED or ROLE_NOT_PERMITTED, rolls back, so the code stays usable, and
// answers only somebody who has the code.
func (s *SignIn) VerifyOTP(ctx context.Context, cmd VerifySignInOTP) (_ SignInResult, refusal error) {
	const op = "verify sign-in code"
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditSignInOTP, IP: cmd.IP, UserAgent: userAgent(cmd.UserAgent)}
	if err := s.d.Limits.CheckIP(ctx, RuleVerifyIP, cmd.IP); err != nil {
		return SignInResult{}, err // not audited: the per-IP limits bound the volume, not audit rows
	}
	h := sha256.Sum256(cmd.Handle)
	f, err := s.d.Flows.FindByHandle(ctx, h[:])
	if err != nil && !hasCode(err, domain.CodeChallengeClosed) {
		return SignInResult{}, fmt.Errorf("%s: %w", op, err)
	}
	st, ok := f.State.(flow.SignInState)
	c := s.o.Clients[f.ClientID]
	var failed string // for the operator, as is the flow: the answer does not say that the handle is real
	switch {
	case err != nil:
		failed = otpFailHandle
	case !ok || st.Step != flow.StepFirstFactor:
		failed = otpFailStep
	case c.OTP == "":
		failed = otpFailClient
	case s.o.Origins.Check(f.ClientID, cmd.Origin) != nil:
		failed = otpFailOrigin
	}
	if failed != "" {
		entry.Details = map[string]any{"failed": failed}
		if err == nil {
			entry.AccountID = f.AccountID
			entry.withFlow(f)
		}
		s.d.MAC.OTP(s.d.IDs.New(), cmd.Code) // as a real handle's code costs
		return SignInResult{}, s.fail(ctx, entry, op, codeInvalid())
	}
	entry.AccountID = f.AccountID
	entry.withFlow(f)
	defer func() { s.countRefusal(ctx, f.ClientID, flow.StepFirstFactor, refusal) }()

	var (
		res    SignInResult
		answer error
	)
	// miss is the one answer of a code that does not sign in; the audit alone says why.
	miss := func(failed string) error {
		entry.Details["failed"] = failed
		return codeInvalid()
	}
	err = s.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		a, err := s.d.Accounts.GetForUpdate(ctx, f.AccountID)
		if hasCode(err, domain.CodeNotFound) {
			answer = miss(otpFailAccount)
			return nil
		} else if err != nil {
			return err
		}
		lf, err := s.d.Flows.LockFlow(ctx, f)
		if hasCode(err, domain.CodeChallengeClosed) {
			answer = miss(otpFailClosed) // closed, expired or moved on since it was found
			return nil
		} else if err != nil {
			return err
		}
		chs, err := s.d.Flows.LockChallenges(ctx, f.ID)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(chs, func(ch flow.ChallengeRecord) bool { return ch.Purpose == flow.PurposeSignIn })
		if i < 0 || chs[i].IdentifierID == nil {
			return errors.New("a sign_in flow at first_factor has no sign_in challenge")
		}
		try, err := s.d.Challenges.tryOTP(ctx, chs[i], cmd.Code, s.d.Clock.Now())
		if err != nil {
			return err
		}
		if try.closed {
			answer = miss(otpFailClosed)
			return nil
		} else if try.wrong {
			answer = miss(otpFailCode)
			return nil // commits the try (I-4)
		}
		if _, ok, err := currentVerified(ctx, s.d.Accounts, a.ID, *chs[i].IdentifierID); err != nil {
			return err
		} else if !ok {
			answer = miss(otpFailIdentifier)
			return nil // commits the use: the code proves an address the account no longer has
		}
		if res, answer, err = s.AfterFirstFactor(ctx, FirstFactorPassed{Account: a, ClientID: f.ClientID, Flow: &lf,
			First: st.FirstFactor, DeviceID: s.device(c, cmd.DeviceCookie),
			RefreshCookie: cmd.RefreshCookie, UserAgent: cmd.UserAgent, IP: cmd.IP}); err != nil {
			return err
		} else if answer != nil {
			if !hasCode(answer, domain.CodeAccountRestricted, domain.CodeRoleNotPermitted) {
				answer = miss(otpFailAccount) // the account closed since the code was sent
			}
			return errRefused
		}
		if res.Step == nil {
			return nil // Complete audited the sign-in
		}
		entry.Outcome, entry.Details["step"] = OutcomeSuccess, string(res.Step.Code)
		return s.d.Audit.Write(ctx, entry)
	})
	if err == errRefused { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		err = nil
	}
	if err := s.settle(ctx, entry, op, err, answer); err != nil {
		return SignInResult{}, err
	}
	return res, nil
}

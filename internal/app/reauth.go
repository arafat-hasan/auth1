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
)

// ReauthDeps are the ports the reauthentication uses. Every field is required.
type ReauthDeps struct {
	UnitOfWork UnitOfWork
	Accounts   Accounts
	Sessions   IntrospectionStore
	Throttles  SignInThrottles
	Factors    *SecondFactor
	Audit      AuditWriter
	Hasher     PasswordHasher
	Limits     *RateLimits
	Logger     *slog.Logger
}

// missing returns the names of the fields of d that are nil.
func (d ReauthDeps) missing() []string {
	var out []string
	for _, f := range []struct {
		name string
		nil  bool
	}{
		{"UnitOfWork", d.UnitOfWork == nil}, {"Accounts", d.Accounts == nil}, {"Sessions", d.Sessions == nil},
		{"Throttles", d.Throttles == nil}, {"Factors", d.Factors == nil}, {"Audit", d.Audit == nil},
		{"Hasher", d.Hasher == nil}, {"Limits", d.Limits == nil}, {"Logger", d.Logger == nil},
	} {
		if f.nil {
			out = append(out, f.name)
		}
	}
	return out
}

// ReauthOptions are the reauthentication settings from configuration.
type ReauthOptions struct {
	Origins  ClientOrigins          // each client's own origins (TDD-04 §4.2)
	Throttle account.ThrottlePolicy // sign_in_throttle, the same as the sign-in's
}

// Reauthentication is the check of a sensitive operation (TDD-03 §5.1, SDD D-17): the current
// password and, for an account with a confirmed TOTP factor, the second factor. Every such
// operation uses it, in two calls with its own slow work between them:
//
//	passed, err := reauth.Password(ctx, req) // limits, throttle, password: no transaction (G-4)
//	// hash a new password, draw a secret
//	err = reauth.Do(ctx, passed, func(ctx context.Context, in Reauthenticated) (answer, err error) {
//		// the operation's writes, under the account lock; what its audit adds goes in in.Details
//	})
//
// Call both outside any transaction, in one request, and Do once: a failure is counted after the
// transaction it happened in rolled back, which an outer one would undo.
//
// Whichever part fails, the answer is the same REAUTHENTICATION_REQUIRED; the audit's failed
// detail says which part it was. The password's failures count in the sign-in throttle's bucket of
// the session's device (TDD-07 §4), the second factor's in factor_failures (L-11).
type Reauthentication struct {
	d ReauthDeps
	o ReauthOptions
}

// NewReauthentication returns the reauthentication, or an error naming the missing dependencies
// or the bad option.
func NewReauthentication(d ReauthDeps, o ReauthOptions) (*Reauthentication, error) {
	if m := d.missing(); len(m) > 0 {
		return nil, fmt.Errorf("reauthentication: missing %s", strings.Join(m, ", "))
	}
	if t := o.Throttle; t.Threshold < 1 || t.FirstDelay <= 0 || t.MaxDelay < t.FirstDelay {
		return nil, errors.New("reauthentication: the failure throttle needs a threshold of at least 1 and 0 < first delay ≤ max delay")
	}
	o.Origins = o.Origins.clone()
	return &Reauthentication{d: d, o: o}, nil
}

// ReauthProof is what the request of a sensitive operation carries: the current password and the
// second factor, nil when none was sent. It formats and logs without them.
type ReauthProof struct {
	CurrentPassword flow.Secret
	SecondFactor    *SecondFactorValue
}

// String describes the proof by whether it holds a second factor.
func (p ReauthProof) String() string {
	return fmt.Sprintf("ReauthProof{second factor: %t}", p.SecondFactor != nil)
}

// GoString is String.
func (p ReauthProof) GoString() string { return p.String() }

// Format writes String for every verb.
func (p ReauthProof) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, p.String()) }

// LogValue implements slog.LogValuer with String.
func (p ReauthProof) LogValue() slog.Value { return slog.StringValue(p.String()) }

// ReauthRequest is one reauthentication, for the operation audited as Action. It formats and logs
// as the action only.
type ReauthRequest struct {
	Current CurrentSession
	Proof   ReauthProof
	Meta    RequestMeta
	Action  string
	// Require, if set, refuses an account by whether it has a confirmed TOTP factor
	// (MFA_STATE_INVALID). It runs before the password is verified and again under the lock. A
	// refusal that is no domain error comes back wrapped and unaudited, for errors.Is.
	Require func(hasTOTP bool) error
	// Shadow does the slow work a success does next, so that a wrong password or a missing second
	// factor takes as long. It is required when the caller hashes between Password and Do: without
	// it the time tells that the password was right. Its error is the operation's.
	Shadow func(ctx context.Context) error
}

// String describes the request by its action.
func (r ReauthRequest) String() string { return fmt.Sprintf("ReauthRequest{action: %s}", r.Action) }

// GoString is String.
func (r ReauthRequest) GoString() string { return r.String() }

// Format writes String for every verb.
func (r ReauthRequest) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, r.String()) }

// LogValue implements slog.LogValuer with String.
func (r ReauthRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }

// PasswordPassed is a reauthentication whose password was right; the second factor is still to
// be verified, by Do. Only Password makes one. It formats and logs as its action only.
type PasswordPassed struct {
	req       ReauthRequest
	bucket    account.Bucket
	changedAt time.Time // the verified password's changed_at
}

// String describes the pass by its action.
func (p PasswordPassed) String() string {
	return fmt.Sprintf("PasswordPassed{action: %s}", p.req.Action)
}

// GoString is String.
func (p PasswordPassed) GoString() string { return p.String() }

// Format writes String for every verb.
func (p PasswordPassed) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, p.String()) }

// LogValue implements slog.LogValuer with String.
func (p PasswordPassed) LogValue() slog.Value { return slog.StringValue(p.String()) }

// Reauthenticated is what Do gives the operation, inside its transaction: the account, locked;
// the caller's session; the second factor that passed, none for an account without TOTP; and the
// details of the success audit, bucket and second_factor so far, to which the operation may add.
// Do writes the entry.
type Reauthenticated struct {
	Account account.Account
	Current CurrentSession
	Second  flow.SecondFactor
	Details map[string]any
	passed  FactorPassed // Second, for its notice
	// notifyUsed sends that notice, once.
	notifyUsed func(ctx context.Context) error
}

// NotifyUsed sends the notice of a recovery code used to reauthenticate, if one was, which Do
// otherwise sends after op. An op that replaces or erases the recovery codes calls it before its own
// notice, so that the last message is not of codes that are gone. The notice may lock the SMS budget:
// call it after every other lock (G-5).
func (in Reauthenticated) NotifyUsed(ctx context.Context) error { return in.notifyUsed(ctx) }

// The part of a reauthentication that failed, in the audit's failed detail.
const (
	failedPassword        = "password"
	failedPasswordChanged = "password_changed"      // since Password verified it
	failedFactor          = "second_factor"         // wrong or used already
	failedFactorMissing   = "second_factor_missing" // a confirmed TOTP and none sent
)

// reauthenticationRequired is the one answer of every failed part (TDD-03 §5.1).
func reauthenticationRequired() error {
	return &domain.Error{Code: domain.CodeReauthenticationRequired,
		Detail: "Confirm the current password and, with an authenticator set up, a second factor."}
}

// entry is an audit entry of req's operation, by the account through its session.
func (r *Reauthentication) entry(req ReauthRequest) AuditEntry {
	return AuditEntry{AccountID: req.Current.AccountID, ActorKind: ActorAccount, ActorID: req.Current.AccountID.String(),
		Action: req.Action, Outcome: OutcomeSuccess, ClientID: req.Current.ClientID, IP: req.Meta.IP, Details: map[string]any{}}
}

// Password is the first half: everything up to the password, outside any transaction. In order:
// the Origin; L-2, and L-12 when a second factor was sent; the account's status; the caller's
// session; Require; L-11 for an account with TOTP; the throttle's delay (SIGN_IN_DELAYED); the
// password. L-11 comes first so that reaching it does not tell that a password was right. A wrong
// password counts in the bucket, in a transaction that locks no account; a missing second factor
// counts as a wrong one. Refusals are audited, but for the per-IP limits. A second factor that
// holds none or both kinds is VALIDATION_FAILED before anything else: found later, it would tell
// that the password was right.
func (r *Reauthentication) Password(ctx context.Context, req ReauthRequest) (*PasswordPassed, error) {
	op, e, id := req.Action, r.entry(req), req.Current.AccountID
	fail := func(err error) (*PasswordPassed, error) {
		return nil, refuse(ctx, r.d.Audit, r.d.Logger, e, op, err)
	}
	if op == "" {
		return nil, errors.New("reauthentication: the request names no audit action")
	}
	if f := req.Proof.SecondFactor; f != nil && f.Kind() == flow.SecondNone {
		return nil, invalidField("second_factor", domain.FieldRequired)
	}
	if err := r.checkOrigin(req.Current, req.Meta); err != nil {
		return fail(err)
	}
	if err := r.d.Limits.CheckIP(ctx, RuleSignInIP, req.Meta.IP); err != nil {
		return nil, err // not audited: the per-IP limits bound the volume, not audit rows
	}
	if req.Proof.SecondFactor != nil {
		if err := r.d.Limits.CheckIP(ctx, RuleVerifyIP, req.Meta.IP); err != nil {
			return nil, err
		}
	}

	a, err := r.d.Accounts.Get(ctx, id)
	if hasCode(err, domain.CodeNotFound) {
		return nil, tokenInvalid() // purged since the middleware's check: no account to audit
	} else if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	if err := fullAccess(a.Status); err != nil {
		return fail(err)
	}
	s, err := r.session(ctx, req.Current)
	if err != nil {
		return fail(err)
	}
	bucket := account.UntrustedBucket
	if s.DeviceID != uuid.Nil {
		bucket = account.DeviceBucket(s.DeviceID)
	}
	e.Details["bucket"] = bucketKind(bucket)
	hasTOTP, err := confirmedTOTP(ctx, r.d.Accounts, id)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	if req.Require != nil {
		if err := req.Require(hasTOTP); err != nil {
			return fail(err)
		}
	}
	if hasTOTP {
		if err := r.d.Factors.Limited(a); err != nil {
			return fail(err)
		}
	}
	delay, err := r.d.Throttles.Delay(ctx, id, bucket)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	if delay > 0 {
		return fail(&domain.Error{Code: domain.CodeSignInDelayed,
			Detail: "too many wrong passwords; try again later", RetryAfter: ceilSecond(delay)})
	}

	cred, err := r.d.Accounts.PasswordCredential(ctx, id)
	if hasCode(err, domain.CodeNotFound) {
		return fail(tokenInvalid()) // every account has a password until it is deleted
	} else if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	ok, _, err := r.d.Hasher.Verify(ctx, cred.Hash, cred.PepperKID, req.Proof.CurrentPassword)
	if errors.Is(err, ErrPasswordHashInvalid) || errors.Is(err, ErrPepperKeyUnknown) {
		r.d.Logger.LogAttrs(ctx, slog.LevelError, "stored password unusable", slog.String("account_id", id.String()),
			slog.String("pepper_kid", cred.PepperKID), slog.String("error", err.Error()))
		return nil, fmt.Errorf("%s: verify the password of account %s: %w", op, id, err)
	} else if err != nil {
		return fail(err)
	}
	if !ok {
		if err := countWrongPassword(ctx, r.d.UnitOfWork, r.d.Throttles, id, bucket, r.o.Throttle); err != nil {
			return nil, fmt.Errorf("%s: %w", op, err)
		}
		e.Details["failed"] = failedPassword
		_, err := fail(reauthenticationRequired())
		return nil, r.shadowed(ctx, req, err)
	}
	if hasTOTP && req.Proof.SecondFactor == nil {
		if _, err := r.d.Factors.Fail(ctx, id, nil); err != nil {
			return nil, fmt.Errorf("%s: %w", op, err)
		}
		e.Details["failed"] = failedFactorMissing
		_, err := fail(reauthenticationRequired())
		return nil, r.shadowed(ctx, req, err)
	}
	req.Proof.CurrentPassword = nil // verified: Do needs the second factor alone
	return &PasswordPassed{req: req, bucket: bucket, changedAt: cred.ChangedAt}, nil
}

// shadowed runs the request's Shadow and returns answer, or the Shadow's error.
func (r *Reauthentication) shadowed(ctx context.Context, req ReauthRequest, answer error) error {
	if req.Shadow != nil {
		if err := req.Shadow(ctx); err != nil {
			return fmt.Errorf("%s: %w", req.Action, err)
		}
	}
	return answer
}

// checkOrigin refuses a request whose Origin is not one of the caller's client (TDD-04 §4.2).
func (r *Reauthentication) checkOrigin(cur CurrentSession, m RequestMeta) error {
	return r.o.Origins.Check(cur.ClientID, m.Origin)
}

// lockCaller locks the caller's account and decides again, under the lock, that it has full
// access and that the caller's session is live: answer is the refusal. Every step that changes the
// account for a bearer caller starts its transaction with it.
func (r *Reauthentication) lockCaller(ctx context.Context, cur CurrentSession) (a account.Account, answer, err error) {
	a, err = r.d.Accounts.GetForUpdate(ctx, cur.AccountID)
	if hasCode(err, domain.CodeNotFound) {
		return account.Account{}, tokenInvalid(), nil
	} else if err != nil {
		return account.Account{}, nil, err
	}
	if err := fullAccess(a.Status); err != nil {
		return account.Account{}, err, nil
	}
	if _, err := r.session(ctx, cur); hasCode(err, domain.CodeTokenInvalid) {
		return account.Account{}, err, nil
	} else if err != nil {
		return account.Account{}, nil, err
	}
	return a, nil, nil
}

// session reads the caller's session, which must still back its token: else TOKEN_INVALID. It
// locks nothing, so the operation may still lock flows and challenges (G-5).
func (r *Reauthentication) session(ctx context.Context, cur CurrentSession) (IntrospectedSession, error) {
	s, found, err := r.d.Sessions.IntrospectSession(ctx, cur.SessionID)
	if err != nil {
		return IntrospectedSession{}, err
	}
	if TokenSession(s, found, cur.AccountID, cur.ClientID) != "" {
		return IntrospectedSession{}, tokenInvalid()
	}
	return s, nil
}

// Do is the second half and the operation itself, in one transaction. Under the account lock it
// checks again the status, the session, that the password has not changed, Require and L-11,
// verifies the second factor of an account with TOTP, resets the bucket, runs op and writes the
// success audit. op must not lock the caller's session before a flow (G-5).
//
// op refuses with its answer and fails with its err. Either rolls everything back: a code the
// request carried was not accepted, and may be used again. Only an answer is audited, so a refusal
// op got from a port, such as RESEND_TOO_SOON, must be returned as answer, and so must a spent SMS
// budget (sendRefusal), though its code is UNAVAILABLE; any other UNAVAILABLE is an err. A
// wrong code, once rolled back, counts in factor_failures and answers REAUTHENTICATION_REQUIRED even
// when it is the failure that passes L-11, as RATE_LIMITED would tell that the password was right.
// Only when other requests reached L-11 since Password is the answer RATE_LIMITED.
func (r *Reauthentication) Do(ctx context.Context, p *PasswordPassed, op func(ctx context.Context, in Reauthenticated) (answer, err error)) error {
	var (
		req    = p.req
		id     = req.Current.AccountID
		failed string // the part that failed, when answer is REAUTHENTICATION_REQUIRED
		answer error
	)
	details := func(e AuditEntry) AuditEntry {
		e.Details["bucket"] = bucketKind(p.bucket)
		return e
	}
	err := r.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		a, refusal, err := r.lockCaller(ctx, req.Current)
		if err != nil {
			return err
		} else if refusal != nil {
			answer = refusal
			return errRefused
		}
		e := details(r.entry(req))
		in := Reauthenticated{Account: a, Current: req.Current, Second: flow.SecondNone, Details: e.Details}
		if failed, answer, err = r.recheck(ctx, p, a, &in); err != nil {
			return err
		} else if answer != nil {
			return errRefused
		}
		if err := r.d.Throttles.Reset(ctx, id, p.bucket); err != nil {
			return err
		}
		in.Details["second_factor"] = secondFactorName(in.Second)
		notified := false
		in.notifyUsed = func(ctx context.Context) error {
			if notified {
				return nil
			}
			notified = true
			skip, err := r.d.Factors.NotifyUsed(ctx, a, in.passed)
			if skip != "" {
				e.Details["recovery_code_notice_skipped"] = string(skip)
			}
			return err
		}
		if answer, err = op(ctx, in); err != nil {
			return err
		} else if answer != nil {
			return errRefused
		}
		// After op's own messages: the notice may lock the SMS budget, the last lock (G-5).
		if err := in.NotifyUsed(ctx); err != nil {
			return err
		}
		return r.d.Audit.Write(ctx, e)
	})
	switch {
	case err == nil:
		return nil
	case err != errRefused: //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		return fmt.Errorf("%s: %w", req.Action, err)
	}
	e := details(r.entry(req))
	if failed != "" {
		e.Details["failed"] = failed
	}
	switch failed {
	case failedFactor:
		_, err = r.d.Factors.FailCode(ctx, id, nil, req.Proof.SecondFactor.Kind())
	case failedFactorMissing:
		_, err = r.d.Factors.Fail(ctx, id, nil)
	default:
		err = nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", req.Action, err)
	}
	return refuse(ctx, r.d.Audit, r.d.Logger, e, req.Action, answer)
}

// recheck decides p again on the account a, as lockCaller locked it, and verifies its second factor
// into in. It returns the refusal, with the part that failed when that is REAUTHENTICATION_REQUIRED.
func (r *Reauthentication) recheck(ctx context.Context, p *PasswordPassed, a account.Account, in *Reauthenticated) (failed string, answer, err error) {
	cred, err := r.d.Accounts.PasswordCredential(ctx, a.ID)
	if err != nil {
		return "", nil, err
	}
	if !cred.ChangedAt.Equal(p.changedAt) {
		return failedPasswordChanged, reauthenticationRequired(), nil
	}
	hasTOTP, err := confirmedTOTP(ctx, r.d.Accounts, a.ID)
	if err != nil {
		return "", nil, err
	}
	if p.req.Require != nil {
		if err := p.req.Require(hasTOTP); err != nil {
			return "", err, nil
		}
	}
	if !hasTOTP {
		return "", nil, nil
	}
	if err := r.d.Factors.Limited(a); err != nil {
		return "", err, nil
	}
	if p.req.Proof.SecondFactor == nil {
		return failedFactorMissing, reauthenticationRequired(), nil // confirmed since Password
	}
	passed, ok, err := r.d.Factors.Verify(ctx, a, *p.req.Proof.SecondFactor)
	if err != nil {
		return "", nil, err
	}
	if !ok {
		return failedFactor, reauthenticationRequired(), nil
	}
	in.Second, in.passed = passed.Kind, passed
	return "", nil, nil
}

// secondFactorName is the factor for the audit: none when there was none to pass.
func secondFactorName(f flow.SecondFactor) string {
	if f == flow.SecondNone {
		return "none"
	}
	return string(f)
}

// confirmedTOTP reports whether the account has a confirmed TOTP factor.
func confirmedTOTP(ctx context.Context, accounts Accounts, accountID uuid.UUID) (bool, error) {
	f, err := accounts.TOTPFactor(ctx, accountID)
	if hasCode(err, domain.CodeNotFound) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	clear(f.Secret)
	return f.ConfirmedAt != nil, nil
}

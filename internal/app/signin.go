package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// SignInClient is what sign-in needs of a configured client (SDD D-6).
type SignInClient struct {
	ID            string
	Audience      string
	AllowedRoles  []string
	Password      bool            // password is in first_factors
	OTP           message.Channel // otp_channel when otp is in first_factors, else empty
	MFARequired   bool            // mfa: required
	BodyTransport bool            // refresh_transport: body (a native client)
}

// SignInOptions are the sign-in settings from configuration.
type SignInOptions struct {
	// Clients are the configured clients, by id.
	Clients map[string]SignInClient
	// Origins are the clients' own origins (TDD-04 §4.2).
	Origins ClientOrigins
	// FlowTTL is mfa.sign_in_flow_ttl, IdleTTL and AbsoluteTTL are tokens.refresh_idle_ttl and
	// tokens.refresh_absolute_ttl; each above 0.
	FlowTTL, IdleTTL, AbsoluteTTL time.Duration
	// KnownDeviceWindow is how long after its last session ended a device stays known (TDD-07 §4:
	// 90 days, or retention.revoked_sessions when the purge removes the session sooner); above 0.
	KnownDeviceWindow time.Duration
	// RestrictedSignIn is statuses.restricted_sign_in.
	RestrictedSignIn bool
	// Throttle is rate_limits.sign_in_failures (L-3): a threshold of at least 1 and
	// 0 < FirstDelay ≤ MaxDelay.
	Throttle account.ThrottlePolicy
}

// SignInDeps are the ports and components the sign-in uses. Every field is required.
type SignInDeps struct {
	UnitOfWork UnitOfWork
	Accounts   Accounts
	Flows      Flows
	Challenges *Challenges // of the sign-in codes
	Sessions   Sessions
	Throttles  SignInThrottles
	Notices    *Notices
	Audit      AuditWriter
	Hasher     PasswordHasher
	Registry   *identifier.Registry
	Limits     *RateLimits
	Bots       BotDefence // of the requests for a code
	Access     AccessIssuer
	Devices    *DeviceCookies
	Factors    *SecondFactor
	MAC        MAC // of the sign-in codes
	Metrics    Metrics
	IDs        IDGenerator
	Clock      Clock
	Rand       io.Reader // crypto/rand.Reader outside tests
	Logger     *slog.Logger
}

// missing returns the names of the fields of d that are nil.
func (d SignInDeps) missing() []string {
	fields := []struct {
		name string
		nil  bool
	}{
		{"UnitOfWork", d.UnitOfWork == nil}, {"Accounts", d.Accounts == nil}, {"Flows", d.Flows == nil},
		{"Challenges", d.Challenges == nil}, {"Sessions", d.Sessions == nil}, {"Throttles", d.Throttles == nil}, {"Notices", d.Notices == nil},
		{"Audit", d.Audit == nil}, {"Hasher", d.Hasher == nil}, {"Registry", d.Registry == nil},
		{"Limits", d.Limits == nil}, {"Bots", d.Bots == nil}, {"Access", d.Access == nil}, {"Devices", d.Devices == nil}, {"Factors", d.Factors == nil},
		{"MAC", d.MAC == nil}, {"Metrics", d.Metrics == nil},
		{"IDs", d.IDs == nil}, {"Clock", d.Clock == nil}, {"Rand", d.Rand == nil}, {"Logger", d.Logger == nil},
	}
	var out []string
	for _, f := range fields {
		if f.nil {
			out = append(out, f.name)
		}
	}
	return out
}

// SignIn is the password sign-in (TDD-02 §5.1), the sign-in by code (§5.2) and the completion of
// every sign-in (§5.3). The password is verified, and rehashed, outside any transaction (G-4);
// then one transaction locks the account, decides again on what it reads under the lock, and opens
// the sign_in flow of a second step or completes the sign-in. No identifier value, password, code,
// handle, token or cookie goes into an error, an event or an audit entry (G-6).
type SignIn struct {
	d SignInDeps
	o SignInOptions
}

// NewSignIn returns the sign-in, or an error naming the missing dependencies or the bad option.
// It keeps its own copy of the options' clients.
func NewSignIn(d SignInDeps, o SignInOptions) (*SignIn, error) {
	if m := d.missing(); len(m) > 0 {
		return nil, fmt.Errorf("sign-in: missing %s", strings.Join(m, ", "))
	}
	if o.FlowTTL <= 0 || o.IdleTTL <= 0 || o.AbsoluteTTL <= 0 || o.KnownDeviceWindow <= 0 {
		return nil, errors.New("sign-in: the flow, refresh and known-device lifetimes must be above 0")
	}
	for _, c := range o.Clients {
		if c.OTP != "" && d.Challenges.OTPTTL() > o.FlowTTL {
			return nil, errors.New("sign-in: the flow lifetime must not be below the code's")
		}
	}
	if t := o.Throttle; t.Threshold < 1 || t.FirstDelay <= 0 || t.MaxDelay < t.FirstDelay {
		return nil, errors.New("sign-in: the failure throttle needs a threshold of at least 1 and 0 < first delay ≤ max delay")
	}
	o.Clients, o.Origins = maps.Clone(o.Clients), o.Origins.clone()
	return &SignIn{d: d, o: o}, nil
}

// The audit actions of the sign-in.
const (
	auditSignInPassword = "sign_in.password" // the first factor, a password
	auditSignIn         = "sign_in"          // a completed sign-in (TDD-02 §5.3)
)

// SignInPassword is a sign-in with a password (POST /v1/sessions). It formats and logs as its
// client and identifier type only: never the value, the password or a cookie.
type SignInPassword struct {
	ClientID     string
	Type         string
	Value        string // raw, as typed
	Password     flow.Secret
	DeviceCookie string // the __Host-auth1_dev cookie's value, if any
	// RefreshCookie is the request's refresh cookie, if any: its session ends when this request
	// completes the sign-in (TDD-04 §2).
	RefreshCookie session.Secret
	UserAgent     string
	Origin        string // the request's Origin header, empty when absent (TDD-04 §4.2)
	IP            netip.Addr
}

// String describes the request without its personal or secret fields.
func (c SignInPassword) String() string {
	return fmt.Sprintf("SignInPassword{client: %s, type: %s}", c.ClientID, c.Type)
}

// GoString is String.
func (c SignInPassword) GoString() string { return c.String() }

// Format writes String for every verb.
func (c SignInPassword) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c SignInPassword) LogValue() slog.Value { return slog.StringValue(c.String()) }

// StepCode is the second step a sign-in continues with (TDD-03 §3.4). It is not an error.
type StepCode string

// The second steps.
const (
	StepMFARequired          StepCode = "MFA_REQUIRED"           // give a TOTP or recovery code
	StepMFAEnrolmentRequired StepCode = "MFA_ENROLMENT_REQUIRED" // enrol TOTP first (TDD-03 §4.1)
)

// SignInStep is a sign-in waiting for its second step: the sign_in flow, its handle (returned
// once, stored as its SHA-256) and when it expires.
type SignInStep struct {
	Code      StepCode
	FlowID    uuid.UUID
	Handle    flow.Secret
	ExpiresAt time.Time
}

// SignInResult is a sign-in's answer: tokens, or a second step. Exactly one is set.
type SignInResult struct {
	Tokens *SignedIn
	Step   *SignInStep
}

// Password signs in with a password (TDD-02 §5.1). Before any hashing: the client and the
// identifier type, then L-2. An identifier that matches no verified one costs a dummy
// verification and answers INVALID_CREDENTIALS, like a wrong password. A delayed bucket answers
// SIGN_IN_DELAYED without verifying. A wrong password counts in the bucket, in a transaction that
// locks no account. A correct one is decided by SDD §8.1 and the client's roles, on an unlocked
// read, and again under the account lock in the transaction that resets the bucket, writes a
// rehash, and opens the sign_in flow of a second step or completes the sign-in.
func (s *SignIn) Password(ctx context.Context, cmd SignInPassword) (_ SignInResult, refusal error) {
	const op = "sign in"
	ua := userAgent(cmd.UserAgent)
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditSignInPassword, ClientID: cmd.ClientID,
		IP: cmd.IP, UserAgent: ua}
	c, ok := s.o.Clients[cmd.ClientID]
	if !ok {
		return SignInResult{}, s.fail(ctx, entry, op, invalidField("client_id", domain.FieldUnknown))
	}
	if err := s.o.Origins.Check(cmd.ClientID, cmd.Origin); err != nil {
		return SignInResult{}, s.fail(ctx, entry, op, err)
	}
	if !c.Password {
		return SignInResult{}, s.fail(ctx, entry, op, invalidField("client_id", domain.FieldNotAllowed))
	}
	if p, ok := s.d.Registry.Policy(cmd.Type); !ok || !p.SignIn {
		return SignInResult{}, s.fail(ctx, entry, op, invalidField("identifier.type", domain.FieldNotAllowed))
	}
	if err := s.d.Limits.CheckIP(ctx, RuleSignInIP, cmd.IP); err != nil {
		return SignInResult{}, err // not audited: the per-IP limits bound the volume, not audit rows
	}
	defer func() { s.countRefusal(ctx, c.ID, flow.StepFirstFactor, refusal) }()

	value, err := s.d.Registry.Normalise(cmd.Type, cmd.Value)
	if err != nil {
		return SignInResult{}, s.unknown(ctx, entry, op, cmd.Password)
	}
	id, err := s.d.Accounts.FindVerified(ctx, cmd.Type, value)
	if hasCode(err, domain.CodeNotFound) {
		return SignInResult{}, s.unknown(ctx, entry, op, cmd.Password)
	} else if err != nil {
		return SignInResult{}, fmt.Errorf("%s: %w", op, err)
	}
	a, err := s.d.Accounts.Get(ctx, id.AccountID)
	if hasCode(err, domain.CodeNotFound) {
		return SignInResult{}, s.unknown(ctx, entry, op, cmd.Password) // purged since the lookup
	} else if err != nil {
		return SignInResult{}, fmt.Errorf("%s: %w", op, err)
	}
	cred, err := s.d.Accounts.PasswordCredential(ctx, a.ID)
	if hasCode(err, domain.CodeNotFound) {
		return SignInResult{}, s.unknown(ctx, entry, op, cmd.Password) // a deleted account's was erased; an invitation resumed but not accepted has none yet
	} else if err != nil {
		return SignInResult{}, fmt.Errorf("%s: %w", op, err)
	}
	entry.AccountID = a.ID

	device, bucket, err := s.bucket(ctx, c, a.ID, cmd.DeviceCookie)
	if err != nil {
		return SignInResult{}, fmt.Errorf("%s: %w", op, err)
	}
	entry.Details = map[string]any{"bucket": bucketKind(bucket)}
	delay, err := s.d.Throttles.Delay(ctx, a.ID, bucket)
	if err != nil {
		return SignInResult{}, fmt.Errorf("%s: %w", op, err)
	}
	if delay > 0 {
		return SignInResult{}, s.fail(ctx, entry, op, &domain.Error{Code: domain.CodeSignInDelayed,
			Detail: "too many failed sign-ins; try again later", RetryAfter: ceilSecond(delay)})
	}

	ok, needsRehash, err := s.d.Hasher.Verify(ctx, cred.Hash, cred.PepperKID, cmd.Password)
	if errors.Is(err, ErrPasswordHashInvalid) || errors.Is(err, ErrPepperKeyUnknown) {
		// The account cannot sign in until an operator restores the pepper key or the password is
		// reset; nothing else names it.
		s.d.Logger.LogAttrs(ctx, slog.LevelError, "stored password unusable", slog.String("account_id", a.ID.String()),
			slog.String("pepper_kid", cred.PepperKID), slog.String("error", err.Error()))
		return SignInResult{}, fmt.Errorf("%s: verify the password of account %s: %w", op, a.ID, err)
	} else if err != nil {
		return SignInResult{}, s.fail(ctx, entry, op, err)
	}
	if !ok {
		return SignInResult{}, s.wrongPassword(ctx, entry, op, a.ID, bucket)
	}
	if answer, err := s.decide(ctx, a, c); err != nil || answer != nil {
		return SignInResult{}, s.settle(ctx, entry, op, err, answer)
	}
	var rehash, rehashKID string
	if needsRehash {
		if rehash, rehashKID, err = s.d.Hasher.Hash(ctx, cmd.Password); err != nil {
			// The sign-in stands; the next one rehashes.
			s.d.Logger.LogAttrs(ctx, slog.LevelWarn, "password rehash skipped", slog.String("account_id", a.ID.String()),
				slog.String("pepper_kid", cred.PepperKID), slog.String("error", err.Error()))
			rehash = ""
		}
	}
	var (
		res    SignInResult
		answer error
	)
	err = s.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		la, err := s.d.Accounts.GetForUpdate(ctx, a.ID)
		if hasCode(err, domain.CodeNotFound) {
			answer = invalidCredentials() // purged since the first read
			return nil
		} else if err != nil {
			return err
		}
		if answer, err = s.recheck(ctx, la, c, cmd.Type, value, cred); err != nil || answer != nil {
			return err
		}
		if err := s.d.Throttles.Reset(ctx, la.ID, bucket); err != nil {
			return err
		}
		if rehash != "" {
			if _, err := s.d.Accounts.RehashPassword(ctx, la.ID, cred.Hash, rehash, rehashKID); err != nil {
				return err
			}
		}
		if res, answer, err = s.AfterFirstFactor(ctx, FirstFactorPassed{Account: la, ClientID: c.ID,
			First: flow.FirstFactorPassword, DeviceID: device, RefreshCookie: cmd.RefreshCookie, UserAgent: cmd.UserAgent, IP: cmd.IP}); err != nil {
			return err
		} else if answer != nil {
			return errRefused // decided by recheck just before: not reached
		}
		if res.Step == nil {
			return nil // Complete audited the sign-in
		}
		entry.Outcome = OutcomeSuccess
		entry.Details["flow_id"], entry.Details["kind"], entry.Details["step"] = res.Step.FlowID.String(),
			string(flow.KindSignIn), string(res.Step.Code)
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

// bucket returns the device of a valid device cookie, nil without one, and the throttle bucket:
// the device's when the account knows it, else untrusted (TDD-07 §4). A native client's cookie
// is ignored.
func (s *SignIn) bucket(ctx context.Context, c SignInClient, accountID uuid.UUID, cookie string) (*uuid.UUID, account.Bucket, error) {
	id := s.device(c, cookie)
	if id == nil {
		return nil, account.UntrustedBucket, nil
	}
	known, err := s.d.Throttles.KnownDevice(ctx, accountID, *id, s.o.KnownDeviceWindow)
	if err != nil {
		return nil, "", err
	}
	if known {
		return id, account.DeviceBucket(*id), nil
	}
	return id, account.UntrustedBucket, nil
}

// device returns the device of a valid device cookie, nil without one or for a native client,
// whose cookie is ignored.
func (s *SignIn) device(c SignInClient, cookie string) *uuid.UUID {
	if c.BodyTransport || cookie == "" {
		return nil
	}
	if id, ok := s.d.Devices.Parse(cookie); ok {
		return &id
	}
	return nil
}

// bucketKind is the bucket for the audit, without the device id.
func bucketKind(b account.Bucket) string {
	if b == account.UntrustedBucket {
		return string(b)
	}
	return "device"
}

// unknown answers an identifier that matches no account: a dummy verification, so that the time
// does not tell (TDD-03 §1.4 step 4), and INVALID_CREDENTIALS.
func (s *SignIn) unknown(ctx context.Context, e AuditEntry, op string, password flow.Secret) error {
	if _, err := s.d.Hasher.VerifyDummy(ctx, password); err != nil {
		return s.fail(ctx, e, op, err)
	}
	return s.fail(ctx, e, op, invalidCredentials())
}

// wrongPassword counts the failure in the bucket, then audits it (TDD-02 §5.1 step 5), and answers
// INVALID_CREDENTIALS.
func (s *SignIn) wrongPassword(ctx context.Context, e AuditEntry, op string, accountID uuid.UUID, b account.Bucket) error {
	if err := countWrongPassword(ctx, s.d.UnitOfWork, s.d.Throttles, accountID, b, s.o.Throttle); err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	return s.fail(ctx, e, op, invalidCredentials())
}

// countWrongPassword counts a wrong password in the account's bucket, in a transaction of its own
// that locks no account. The audit is not part of it: an entry that cannot be written must not
// leave the guess uncounted.
func countWrongPassword(ctx context.Context, uow UnitOfWork, throttles SignInThrottles, accountID uuid.UUID, b account.Bucket, p account.ThrottlePolicy) error {
	ctx, cancel := outlive(ctx)
	defer cancel()
	return uow.Do(ctx, func(ctx context.Context) error {
		_, err := throttles.Fail(ctx, accountID, b, p)
		return err
	})
}

// outliveTimeout bounds what is written after its request ended.
const outliveTimeout = 5 * time.Second

// outlive is ctx without its end, for the few statements that count and audit a failed guess: a
// client that disconnects once its guess is judged must not leave it uncounted.
func outlive(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), outliveTimeout)
}

// decide applies SDD §8.1 and the client's roles to a: nil when the sign-in goes on, else the
// refusal.
func (s *SignIn) decide(ctx context.Context, a account.Account, c SignInClient) (answer, err error) {
	facts := account.SignInFacts{IdentifierVerified: true, PasswordCorrect: true, RestrictedSignIn: s.o.RestrictedSignIn}
	if err := account.SignIn(a.Status, facts).Err(); err != nil {
		return err, nil
	}
	roles, err := s.roleNames(ctx, a.ID)
	if err != nil {
		return nil, err
	}
	if _, err := account.TokenRoles(roles, c.AllowedRoles); err != nil {
		return err, nil
	}
	return nil, nil
}

// recheck decides again under the account lock (TDD-02 §5.1 step 8). The identifier must still be
// the account's, verified and current, and the password not changed since it was verified (the
// same changed_at; a rehash keeps it): else INVALID_CREDENTIALS. A changed status or role set is
// decided by its new value.
func (s *SignIn) recheck(ctx context.Context, la account.Account, c SignInClient, idType, value string, cred account.PasswordCredential) (answer, err error) {
	id, err := s.d.Accounts.FindVerified(ctx, idType, value)
	if hasCode(err, domain.CodeNotFound) || (err == nil && id.AccountID != la.ID) {
		return invalidCredentials(), nil
	} else if err != nil {
		return nil, err
	}
	now, err := s.d.Accounts.PasswordCredential(ctx, la.ID)
	if hasCode(err, domain.CodeNotFound) || (err == nil && !now.ChangedAt.Equal(cred.ChangedAt)) {
		return invalidCredentials(), nil
	} else if err != nil {
		return nil, err
	}
	return s.decide(ctx, la, c)
}

// countSignedIn counts a sign-in that step completed (auth1_sign_ins_total).
func (s *SignIn) countSignedIn(ctx context.Context, clientID string, step flow.Step, signed SignedIn) {
	result := SignInOK
	if signed.Access.Restricted {
		result = SignInRestricted
	}
	s.d.Metrics.SignIn(ctx, clientID, step, result)
}

// countRefusal is countSignInRefusal on s's metrics.
func (s *SignIn) countRefusal(ctx context.Context, clientID string, step flow.Step, err error) {
	countSignInRefusal(ctx, s.d.Metrics, clientID, step, err)
}

// countSignInRefusal counts the refusal err of a sign-in's step (auth1_sign_ins_total). It counts
// nothing for nil, for a failure, and for a request refused by its validation or its Origin.
func countSignInRefusal(ctx context.Context, m Metrics, clientID string, step flow.Step, err error) {
	var result SignInLabel
	switch {
	case hasCode(err, domain.CodeInvalidCredentials, domain.CodeCodeInvalid, domain.CodeChallengeClosed):
		result = SignInInvalid
	case hasCode(err, domain.CodeSignInDelayed, domain.CodeRateLimited):
		result = SignInDelayed
	case hasCode(err, domain.CodeRegistrationIncomplete):
		if step != flow.StepFirstFactor {
			return // no account goes back to pending, so no later step has the label
		}
		result = SignInPending
	case hasCode(err, domain.CodeAccountRestricted):
		result = SignInRestricted
	case hasCode(err, domain.CodeRoleNotPermitted):
		result = SignInRole
	default:
		return
	}
	m.SignIn(ctx, clientID, step, result)
}

// secondStep returns the second step the account must take on client c (TDD-03 §3.4), empty for
// none.
func (s *SignIn) secondStep(ctx context.Context, accountID uuid.UUID, c SignInClient) (StepCode, error) {
	confirmed, err := confirmedTOTP(ctx, s.d.Accounts, accountID)
	switch {
	case err != nil:
		return "", err
	case confirmed:
		return StepMFARequired, nil
	case c.MFARequired:
		return StepMFAEnrolmentRequired, nil
	}
	return "", nil
}

// FirstFactorPassed is a sign-in whose first factor passed: the account, locked by the caller in
// this transaction; the client; the first factor; the device of a valid device cookie, or nil. A
// registration's completion counts as a password first factor (TDD-02 §3). Flow is the sign_in flow
// at first_factor whose code passed (§5.2), locked, and nil for a password.
type FirstFactorPassed struct {
	Account  account.Account
	ClientID string
	Flow     *flow.Flow
	First    flow.FirstFactor
	DeviceID *uuid.UUID
	// RefreshCookie is the request's refresh cookie, if any: its session ends when this request
	// completes the sign-in (TDD-04 §2).
	RefreshCookie session.Secret
	UserAgent     string
	IP            netip.Addr
}

// matches reports whether p is a password with no flow, or has a flow that is its account's sign_in
// on its client at first_factor by its factor: a code always comes with its flow.
func (p FirstFactorPassed) matches() bool {
	if p.Flow == nil {
		return p.First == flow.FirstFactorPassword
	}
	st, ok := p.Flow.State.(flow.SignInState)
	return ok && p.Flow.Kind == flow.KindSignIn && p.Flow.AccountID == p.Account.ID && p.Flow.ClientID == p.ClientID &&
		st.Step == flow.StepFirstFactor && st.FirstFactor == p.First
}

// AfterFirstFactor decides the second step of a sign-in (TDD-03 §3.4) inside the caller's
// transaction, under its account lock. It first decides SDD §8.1 on the locked account (status and
// token roles): a refusal is answer, and nothing is written. Then an account with a confirmed TOTP
// factor gets a sign_in flow at second_factor (MFA_REQUIRED); one without, on a client with mfa:
// required, a sign_in flow at enrolment (MFA_ENROLMENT_REQUIRED); otherwise the sign-in completes
// at once (Complete). A code's flow (p.Flow) moves to the step or is completed, rather than a new
// one opened; one that does not match p is ErrCompletionMismatch, a fault. Any error is a failure,
// for the caller to roll back. A session or a next step counts in
// auth1_sign_ins_total once the caller commits; the caller counts a refusal, which rolls back. The flow's handle is drawn in the transaction: crypto/rand is not
// the slow work G-4 keeps out. The caller audits an opened step.
func (s *SignIn) AfterFirstFactor(ctx context.Context, p FirstFactorPassed) (res SignInResult, answer, err error) {
	c, ok := s.o.Clients[p.ClientID]
	if !ok {
		return SignInResult{}, nil, fmt.Errorf("after first factor: client %q is not configured", p.ClientID)
	}
	if !p.matches() {
		return SignInResult{}, nil, ErrCompletionMismatch
	}
	if answer, err := s.decide(ctx, p.Account, c); err != nil || answer != nil {
		return SignInResult{}, answer, err
	}
	code, err := s.secondStep(ctx, p.Account.ID, c)
	if err != nil {
		return SignInResult{}, nil, err
	}
	if code == "" {
		signed, err := s.Complete(ctx, Completion{Account: p.Account, ClientID: c.ID, Flow: p.Flow, First: p.First,
			DeviceID: p.DeviceID, RefreshCookie: p.RefreshCookie, UserAgent: p.UserAgent, IP: p.IP})
		if err != nil {
			return SignInResult{}, nil, err
		}
		AfterCommit(ctx, func(ctx context.Context) { s.countSignedIn(ctx, c.ID, flow.StepFirstFactor, signed) })
		return SignInResult{Tokens: &signed}, nil, nil
	}
	step, err := s.openStep(ctx, p, code)
	if err != nil {
		return SignInResult{}, nil, err
	}
	next := SignInMFARequired
	if code == StepMFAEnrolmentRequired {
		next = SignInEnrolmentRequired
	}
	AfterCommit(ctx, func(ctx context.Context) { s.d.Metrics.SignIn(ctx, c.ID, flow.StepFirstFactor, next) })
	return SignInResult{Step: &step}, nil, nil
}

// openStep moves p's flow to the second step, or opens the sign_in flow of one, with the device of
// a valid cookie for the session that completes it. The handle is new either way: the one given
// before any factor passed never works after one. A moved flow keeps its expiry.
func (s *SignIn) openStep(ctx context.Context, p FirstFactorPassed, code StepCode) (SignInStep, error) {
	state := flow.SignInState{FirstFactor: p.First, Step: flow.StepSecondFactor, DeviceID: p.DeviceID}
	if code == StepMFAEnrolmentRequired {
		state.Step = flow.StepEnrolment
	}
	handle, err := flow.NewHandle(s.d.Rand)
	if err != nil {
		return SignInStep{}, err
	}
	h := sha256.Sum256(handle)
	if f := p.Flow; f != nil {
		if err := s.d.Flows.Update(ctx, f.ID, state, f.Attempts); err != nil {
			return SignInStep{}, err
		}
		return SignInStep{Code: code, FlowID: f.ID, Handle: handle, ExpiresAt: f.ExpiresAt}, s.d.Flows.ReplaceHandle(ctx, f.ID, h[:])
	}
	st := SignInStep{Code: code, FlowID: s.d.IDs.New(), Handle: handle, ExpiresAt: s.d.Clock.Now().Add(s.o.FlowTTL)}
	err = s.d.Flows.Open(ctx, flow.NewFlow{
		ID: st.FlowID, Kind: flow.KindSignIn, AccountID: p.Account.ID, ClientID: p.ClientID, HandleHash: h[:],
		State: state, ExpiresAt: st.ExpiresAt,
	})
	return st, err
}

// roleNames returns the names of the account's roles.
func (s *SignIn) roleNames(ctx context.Context, accountID uuid.UUID) ([]string, error) {
	roles, err := s.d.Accounts.Roles(ctx, accountID)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(roles))
	for i, r := range roles {
		names[i] = r.Name
	}
	return names, nil
}

// fail answers a step that did not go through, as refuse does.
func (s *SignIn) fail(ctx context.Context, e AuditEntry, op string, err error) error {
	return refuse(ctx, s.d.Audit, s.d.Logger, e, op, err)
}

// refuse answers an operation that did not go through: a refusal (refusal) is audited outside any
// transaction with its code and returned alone; a failure, ErrOverloaded and ErrStoreUnavailable
// included, is returned wrapped with op, unaudited. The entry is written even when
// the request has ended; one that cannot be written is logged, and the refusal stands.
func refuse(ctx context.Context, audit AuditWriter, logger *slog.Logger, e AuditEntry, op string, err error) error {
	de := refusal(err)
	if de == nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	e.Outcome = OutcomeFailure
	e.Details = maps.Clone(e.Details)
	if e.Details == nil {
		e.Details = map[string]any{}
	}
	e.Details["code"] = string(de.Code)
	actx, cancel := outlive(ctx)
	defer cancel()
	if aerr := audit.Write(actx, e); aerr != nil {
		logger.LogAttrs(ctx, slog.LevelError, "audit write failed", slog.String("action", e.Action),
			slog.String("code", string(de.Code)), slog.String("account_id", e.AccountID.String()),
			slog.String("client_id", e.ClientID), slog.String("error", aerr.Error()))
	}
	return err
}

// settle ends a step after its transaction: err is the transaction's failure, answer the refusal
// it decided.
func (s *SignIn) settle(ctx context.Context, e AuditEntry, op string, err, answer error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if answer != nil {
		return s.fail(ctx, e, op, answer)
	}
	return nil
}

// invalidCredentials is the answer for an unknown identifier, a wrong password and a deleted
// account alike.
func invalidCredentials() error {
	return &domain.Error{Code: domain.CodeInvalidCredentials, Detail: "the identifier or password is wrong"}
}

// ceilSecond rounds d up to a whole second, for Retry-After.
func ceilSecond(d time.Duration) time.Duration {
	if r := d % time.Second; r != 0 {
		d += time.Second - r
	}
	return d
}

// maxUserAgent is the most of a User-Agent header kept, in bytes.
const maxUserAgent = 512

// userAgent returns ua cut to maxUserAgent bytes at a character boundary, and valid UTF-8.
func userAgent(ua string) string {
	ua = strings.ToValidUTF8(ua, "")
	if len(ua) <= maxUserAgent {
		return ua
	}
	cut := maxUserAgent
	for cut > 0 && !utf8.RuneStart(ua[cut]) {
		cut--
	}
	return ua[:cut]
}

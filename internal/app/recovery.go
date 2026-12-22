package app

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/password"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// The audit actions of a password reset (TDD-02 §6).
const (
	auditResetRequest  = "password_reset.request"
	auditResetStart    = "password_reset.start"
	auditResetComplete = "password_reset.complete"
)

// RecoveryDeps are the ports a password reset uses. Every field is required.
type RecoveryDeps struct {
	UnitOfWork UnitOfWork
	Accounts   Accounts
	Flows      Flows
	Challenges *Challenges // its LinkTTL must be RecoveryOptions.FlowTTL: the link lives as long as the flow
	Factors    *SecondFactor
	Sessions   Sessions
	Throttles  SignInThrottles
	Notices    *Notices
	Outbox     OutboxWriter
	Audit      AuditWriter
	Hasher     PasswordHasher
	Registry   *identifier.Registry
	Limits     *RateLimits
	IDs        IDGenerator
	Clock      Clock
	MAC        MAC
	Rand       io.Reader // crypto/rand.Reader outside tests
	Logger     *slog.Logger
}

// RecoveryOptions are the password-reset settings from configuration.
type RecoveryOptions struct {
	// Clients are the ids of the clients with a link_base_url: a link needs it.
	Clients map[string]bool
	// Origins are the clients' own origins (TDD-04 §4.2).
	Origins ClientOrigins
	// Via is recovery.via: the identifier type resets are requested with, of the email channel.
	Via string
	// SMSStepUp is recovery.sms_step_up (SDD D-10).
	SMSStepUp bool
	// FlowTTL is links.reset_ttl: how long the flow, and its link, stay open.
	FlowTTL time.Duration
	// AccountLimit is rate_limits.reset_account (L-6).
	AccountLimit RateLimit
	// Password is the password policy (TDD-03 §2).
	Password password.Policy
}

// Recovery is the password reset by emailed link (TDD-02 §6, SDD D-10): Request, Start and
// Complete, one per endpoint.
type Recovery struct {
	d   RecoveryDeps
	o   RecoveryOptions
	via identifier.Type // the type of o.Via
}

// NewRecovery returns the password reset, or an error naming the missing dependencies or the bad
// option: Via must be a type of the registry of the email channel, and the links must live as
// long as the flow.
func NewRecovery(d RecoveryDeps, o RecoveryOptions) (*Recovery, error) {
	var missing []string
	for _, f := range []struct {
		name string
		nil  bool
	}{
		{"UnitOfWork", d.UnitOfWork == nil}, {"Accounts", d.Accounts == nil}, {"Flows", d.Flows == nil},
		{"Challenges", d.Challenges == nil}, {"Factors", d.Factors == nil}, {"Sessions", d.Sessions == nil},
		{"Throttles", d.Throttles == nil}, {"Notices", d.Notices == nil}, {"Outbox", d.Outbox == nil},
		{"Audit", d.Audit == nil}, {"Hasher", d.Hasher == nil}, {"Registry", d.Registry == nil},
		{"Limits", d.Limits == nil}, {"IDs", d.IDs == nil}, {"Clock", d.Clock == nil}, {"MAC", d.MAC == nil},
		{"Rand", d.Rand == nil}, {"Logger", d.Logger == nil},
	} {
		if f.nil {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("recovery: missing %s", strings.Join(missing, ", "))
	}
	via, ok := d.Registry.Type(o.Via)
	if !ok {
		return nil, fmt.Errorf("recovery: the recovery identifier type %q is not configured", o.Via)
	}
	if via.Channel() != message.Email {
		return nil, fmt.Errorf("recovery: the recovery identifier type %q is not of the email channel", o.Via)
	}
	if o.FlowTTL <= 0 {
		return nil, errors.New("recovery: the flow lifetime must be above 0")
	}
	if d.Challenges.LinkTTL() != o.FlowTTL {
		return nil, errors.New("recovery: the link lifetime must be the flow lifetime")
	}
	if o.AccountLimit.Limit < 1 || o.AccountLimit.Window <= 0 {
		return nil, errors.New("recovery: the per-account limit needs a limit and a window above 0")
	}
	o.Clients, o.Origins = maps.Clone(o.Clients), o.Origins.clone()
	return &Recovery{d: d, o: o, via: via}, nil
}

// RequestReset is a request for a reset link (POST /v1/password-resets). It formats and logs as
// its client only: never the value.
type RequestReset struct {
	ClientID string
	Value    string // raw, as typed
	Origin   string // the request's Origin header, empty when absent (TDD-04 §4.2)
	IP       netip.Addr
}

// String describes the request without its value.
func (c RequestReset) String() string { return fmt.Sprintf("RequestReset{client: %s}", c.ClientID) }

// GoString is String.
func (c RequestReset) GoString() string { return c.String() }

// Format writes String for every verb.
func (c RequestReset) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c RequestReset) LogValue() slog.Value { return slog.StringValue(c.String()) }

// errResetSkip rolls back a request that sends nothing: it then opens nothing either.
var errResetSkip = errors.New("recovery: nothing sent")

// Request serves POST /v1/password-resets (TDD-02 §6 step 1). Its answer is the same whatever the
// account state (SDD §8.1): nil, except VALIDATION_FAILED for an unknown client (or one with no
// link_base_url) and an error for a store failure. After L-5 and L-8 (silent), a value of the
// recovery type that is a verified, current identifier of an active, suspended or banned account
// gets, in one transaction under the account lock, a password_reset flow with a reset_link
// challenge, sent; opening it replaces the account's open reset. The transaction rolls back,
// opening nothing, when it would send nothing: the status, the identifier no longer current and
// verified, the account at L-6 (CountOpened) or the send refused by L-7 or L-9, so the previous
// link stays valid and only sent links count; it is audited with skipped. A value that does not
// normalise answers nil at once; one matching no verified identifier answers nil unaudited. Every
// value that normalises takes the address lock and counts its sends, hit, skip or miss, so the
// lock does not tell them apart; a hit still does more work than a miss.
func (r *Recovery) Request(ctx context.Context, cmd RequestReset) error {
	const op = "request password reset"
	if !r.o.Clients[cmd.ClientID] {
		return r.fail(ctx, AuditEntry{ActorKind: ActorAnonymous, Action: auditResetRequest, ClientID: cmd.ClientID,
			IP: cmd.IP}, op, invalidField("client_id", domain.FieldUnknown))
	}
	if err := r.o.Origins.Check(cmd.ClientID, cmd.Origin); err != nil {
		return r.fail(ctx, AuditEntry{ActorKind: ActorAnonymous, Action: auditResetRequest, ClientID: cmd.ClientID,
			IP: cmd.IP}, op, err)
	}
	if err := r.d.Limits.CheckIP(ctx, RuleResetIP, cmd.IP); err != nil {
		return nil //nolint:nilerr // always 202: the per-IP limit refuses silently (L-5)
	}
	if err := r.d.Limits.CheckIP(ctx, RuleSendIP, cmd.IP); err != nil {
		return nil //nolint:nilerr // as L-5 (L-8)
	}
	value, err := r.d.Registry.Normalise(r.o.Via, cmd.Value)
	if err != nil {
		return nil //nolint:nilerr // always 202 (TDD-02 §6 step 1)
	}
	// addressLock takes the address lock and counts the sends, as a send does (I-21), sending
	// nothing: a value that sends nothing costs the same lock as one that does.
	addressLock := func(ctx context.Context) error {
		_, err := r.d.Challenges.SendBatch(ctx, r.o.Via, value, r.via.Channel(), nil)
		return err
	}
	id, err := r.d.Accounts.FindVerified(ctx, r.o.Via, value)
	if hasCode(err, domain.CodeNotFound) {
		err = r.d.UnitOfWork.Do(ctx, addressLock)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if id.ID == uuid.Nil {
		return nil
	}
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditResetRequest, AccountID: id.AccountID,
		ClientID: cmd.ClientID, IP: cmd.IP, Outcome: OutcomeSuccess, Details: map[string]any{}}
	var skipped string
	err = r.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		// skip rolls back a request that sends nothing, after the address lock (G-5: last).
		skip := func(reason string) error {
			if err := addressLock(ctx); err != nil {
				return err
			}
			skipped = reason
			return errResetSkip
		}
		a, err := r.d.Accounts.GetForUpdate(ctx, id.AccountID)
		if err != nil {
			return err
		}
		if !resettable(a.Status) {
			return skip("status")
		}
		cur, ok, err := r.currentVerified(ctx, a.ID, id.ID)
		if err != nil {
			return err
		}
		if !ok {
			return skip("identifier")
		}
		n, err := r.d.Flows.CountOpened(ctx, a.ID, flow.KindPasswordReset, r.o.AccountLimit.Window)
		if err != nil {
			return err
		}
		if n >= r.o.AccountLimit.Limit {
			return skip("account_limit")
		}
		handle, err := flow.NewHandle(r.d.Rand)
		if err != nil {
			return err
		}
		hh := sha256.Sum256(handle)
		f := flow.NewFlow{ID: r.d.IDs.New(), Kind: flow.KindPasswordReset, AccountID: a.ID, ClientID: cmd.ClientID,
			HandleHash: hh[:], State: flow.PasswordResetState{}, ExpiresAt: r.d.Clock.Now().Add(r.o.FlowTTL)}
		if err := r.d.Flows.Open(ctx, f); err != nil {
			return err
		}
		ch, err := r.d.Challenges.OpenResetLink(ctx, f.ID, cur)
		if err != nil {
			return err
		}
		err = r.d.Challenges.Send(ctx, a, ch, cur, r.via.Channel())
		if hasCode(err, domain.CodeResendTooSoon, domain.CodeRateLimited) {
			skipped = "send_limit"
			return errResetSkip
		} else if err != nil {
			return err
		}
		entry.withFlow(flow.Flow{ID: f.ID, Kind: f.Kind, ClientID: f.ClientID})
		entry.Details["sent"] = true
		return r.d.Audit.Write(ctx, entry)
	})
	if err == errResetSkip { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		entry.Details = map[string]any{"sent": false, "skipped": skipped}
		r.audit(ctx, entry)
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	return nil
}

// resettable reports whether an account in status s may reset its password (SDD §8.1).
func resettable(s account.Status) bool {
	return s == account.StatusActive || s == account.StatusSuspended || s == account.StatusBanned
}

// currentVerified returns the account's current identifier idID, decrypted, when it is still
// verified; false when it is retired or unverified.
func (r *Recovery) currentVerified(ctx context.Context, accountID, idID uuid.UUID) (account.Identifier, bool, error) {
	ids, err := r.d.Accounts.Identifiers(ctx, accountID)
	if err != nil {
		return account.Identifier{}, false, err
	}
	for _, id := range ids {
		if id.ID == idID && id.VerifiedAt != nil {
			return id, true, nil
		}
	}
	return account.Identifier{}, false, nil
}

// fail audits the refusal err with its code, outside any transaction, and returns it; an error
// that is not a *domain.Error is wrapped with op and not audited.
func (r *Recovery) fail(ctx context.Context, e AuditEntry, op string, err error) error {
	var de *domain.Error
	if !errors.As(err, &de) {
		return fmt.Errorf("%s: %w", op, err)
	}
	e.Outcome = OutcomeFailure
	e.Details = maps.Clone(e.Details)
	if e.Details == nil {
		e.Details = map[string]any{}
	}
	e.Details["code"] = string(de.Code)
	r.audit(ctx, e)
	return err
}

// audit writes e outside any transaction; a failure is logged with the action alone.
func (r *Recovery) audit(ctx context.Context, e AuditEntry) {
	if err := r.d.Audit.Write(ctx, e); err != nil {
		r.d.Logger.LogAttrs(ctx, slog.LevelError, "audit write failed",
			slog.String("action", e.Action), slog.String("error", err.Error()))
	}
}

// StartReset opens a reset link (POST /v1/password-resets/start). It formats and logs without
// its token.
type StartReset struct {
	Token  flow.Secret
	Origin string // the request's Origin header, empty when absent (TDD-04 §4.2)
	IP     netip.Addr
}

// ResetStarted is the proof completing the reset needs; MaskedPhone is set for ProofSMS only.
type ResetStarted struct {
	FlowID      uuid.UUID
	Proof       flow.Proof
	MaskedPhone string
}

// String describes the request without its token.
func (c StartReset) String() string { return "StartReset{}" }

// GoString is String.
func (c StartReset) GoString() string { return c.String() }

// Format writes String for every verb.
func (c StartReset) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c StartReset) LogValue() slog.Value { return slog.StringValue(c.String()) }

// Start serves POST /v1/password-resets/start (TDD-02 §6 step 2). After L-12, the token must find
// an open reset_link challenge of an open password_reset flow whose account may reset, else the
// same CHALLENGE_CLOSED (I-20). One transaction locks the account, the flow and its challenges
// (G-5), re-checks that the link's identifier is still a current, verified identifier of the
// account, decides the proof and stores it, started. For sms it reuses the flow's open step-up
// challenge to the phone, sending nothing; with none it checks L-8, opens one and sends it, and a
// refusal (L-8, L-7, L-9) rolls everything back and is the answer. Start may be called again: it
// decides the proof afresh each time.
func (r *Recovery) Start(ctx context.Context, cmd StartReset) (ResetStarted, error) {
	const op = "start password reset"
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditResetStart, IP: cmd.IP, Details: map[string]any{}}
	if err := r.d.Limits.CheckIP(ctx, RuleVerifyIP, cmd.IP); err != nil {
		return ResetStarted{}, err // not audited: the per-IP limits bound the volume, not audit rows
	}
	f, link, _, err := r.findLink(ctx, cmd.Token)
	if err != nil {
		return ResetStarted{}, r.fail(ctx, entry, op, err)
	}
	entry.AccountID = f.AccountID
	entry.withFlow(f)
	if err := r.o.Origins.Check(f.ClientID, cmd.Origin); err != nil {
		return ResetStarted{}, r.fail(ctx, entry, op, err)
	}
	var (
		out    ResetStarted
		answer error
	)
	err = r.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		var l lockedReset
		if l, answer, err = r.lock(ctx, f, link, nil); err != nil || answer != nil {
			return err
		}
		proof, phone, err := r.decide(ctx, l.account)
		if err != nil {
			return err
		}
		if proof == flow.ProofSMS {
			if _, ok := l.openStepUp(phone.ID, r.d.Clock.Now()); !ok {
				if answer = r.d.Limits.CheckIP(ctx, RuleSendIP, cmd.IP); answer != nil {
					return errResetSkip
				}
				ch, err := r.d.Challenges.OpenResetStepUp(ctx, f.ID, phone)
				if err != nil {
					return err
				}
				err = r.d.Challenges.Send(ctx, l.account, ch, phone, message.SMS)
				if hasCode(err, domain.CodeResendTooSoon, domain.CodeRateLimited) {
					answer = err
					return errResetSkip
				} else if err != nil {
					return err
				}
			}
			out.MaskedPhone = identifier.MaskPhone(phone.Value)
		}
		if err := r.d.Flows.Update(ctx, f.ID, flow.PasswordResetState{Started: true, Proof: proof}, l.flow.Attempts); err != nil {
			return err
		}
		out.FlowID, out.Proof = f.ID, proof
		e := entry
		e.Outcome, e.Details = OutcomeSuccess, map[string]any{"flow_id": f.ID.String(), "kind": string(f.Kind),
			"proof": string(proof)}
		return r.d.Audit.Write(ctx, e)
	})
	if err != nil && err != errResetSkip { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		return ResetStarted{}, fmt.Errorf("%s: %w", op, err)
	}
	if answer != nil {
		return ResetStarted{}, r.fail(ctx, entry, op, answer)
	}
	return out, nil
}

// findLink returns the open password_reset flow and reset_link challenge the link token finds,
// unlocked; CHALLENGE_CLOSED (I-20) for anything else, and for an account that may no longer
// reset.
func (r *Recovery) findLink(ctx context.Context, token flow.Secret) (flow.Flow, flow.ChallengeRecord, account.Account, error) {
	h := sha256.Sum256(token)
	f, ch, err := r.d.Flows.FindLink(ctx, h[:])
	if err != nil {
		return flow.Flow{}, flow.ChallengeRecord{}, account.Account{}, err
	}
	if f.Kind != flow.KindPasswordReset || ch.Purpose != flow.PurposeResetLink {
		return flow.Flow{}, flow.ChallengeRecord{}, account.Account{}, challengeClosed()
	}
	a, err := r.d.Accounts.Get(ctx, f.AccountID)
	if hasCode(err, domain.CodeNotFound) || err == nil && !resettable(a.Status) {
		return flow.Flow{}, flow.ChallengeRecord{}, account.Account{}, challengeClosed()
	}
	if err != nil {
		return flow.Flow{}, flow.ChallengeRecord{}, account.Account{}, err
	}
	return f, ch, a, nil
}

// lockedReset is a reset under its locks: the account, the flow and the flow's challenges.
type lockedReset struct {
	account    account.Account
	flow       flow.Flow
	challenges []flow.ChallengeRecord
}

// openStepUp returns the flow's open reset_step_up challenge to the identifier phoneID.
func (l lockedReset) openStepUp(phoneID uuid.UUID, now time.Time) (flow.ChallengeRecord, bool) {
	for _, ch := range l.challenges {
		if ch.Purpose == flow.PurposeResetStepUp && ch.IdentifierID != nil && *ch.IdentifierID == phoneID &&
			ch.End(now) == flow.EndOpen {
			return ch, true
		}
	}
	return flow.ChallengeRecord{}, false
}

// lock locks f's account, f and its challenges, in the order of G-5, inside the caller's
// transaction, and re-checks what findLink found: the account may reset, the flow and the link
// challenge are open, and the link's identifier is still a current, verified identifier of the
// account. A miss is the answer CHALLENGE_CLOSED, with a nil error. afterAccount, when set, runs
// right after the account lock, for the locks that come next in G-5's order (the throttle rows).
func (r *Recovery) lock(ctx context.Context, f flow.Flow, link flow.ChallengeRecord,
	afterAccount func(ctx context.Context, a account.Account) error,
) (l lockedReset, answer, err error) {
	a, err := r.d.Accounts.GetForUpdate(ctx, f.AccountID)
	if hasCode(err, domain.CodeNotFound) {
		return lockedReset{}, challengeClosed(), nil
	} else if err != nil {
		return lockedReset{}, nil, err
	}
	if !resettable(a.Status) {
		return lockedReset{}, challengeClosed(), nil
	}
	if afterAccount != nil {
		if err := afterAccount(ctx, a); err != nil {
			return lockedReset{}, nil, err
		}
	}
	lf, err := r.d.Flows.LockFlow(ctx, f)
	if hasCode(err, domain.CodeChallengeClosed) {
		return lockedReset{}, challengeClosed(), nil
	} else if err != nil {
		return lockedReset{}, nil, err
	}
	chs, err := r.d.Flows.LockChallenges(ctx, f.ID)
	if err != nil {
		return lockedReset{}, nil, err
	}
	open := false
	for _, ch := range chs {
		if ch.ID == link.ID && ch.End(r.d.Clock.Now()) == flow.EndOpen {
			open = true
		}
	}
	if !open || link.IdentifierID == nil {
		return lockedReset{}, challengeClosed(), nil
	}
	_, ok, err := r.currentVerified(ctx, a.ID, *link.IdentifierID)
	if err != nil {
		return lockedReset{}, nil, err
	}
	if !ok {
		return lockedReset{}, challengeClosed(), nil
	}
	return lockedReset{account: a, flow: lf, challenges: chs}, nil, nil
}

// decide chooses the proof a reset of a needs (TDD-02 §6 step 2, SDD D-10): totp when it has a
// confirmed TOTP factor; otherwise sms, with the phone, when recovery.sms_step_up is on and it has
// a current, verified identifier of an SMS type (the first by type name); otherwise none.
func (r *Recovery) decide(ctx context.Context, a account.Account) (flow.Proof, account.Identifier, error) {
	totp, err := r.d.Accounts.TOTPFactor(ctx, a.ID)
	if err == nil {
		clear(totp.Secret)
		if totp.ConfirmedAt != nil {
			return flow.ProofTOTP, account.Identifier{}, nil
		}
	} else if !hasCode(err, domain.CodeNotFound) {
		return "", account.Identifier{}, err
	}
	if !r.o.SMSStepUp {
		return flow.ProofNone, account.Identifier{}, nil
	}
	ids, err := r.d.Accounts.Identifiers(ctx, a.ID)
	if err != nil {
		return "", account.Identifier{}, err
	}
	for _, id := range ids { // sorted by type
		if t, ok := r.d.Registry.Type(id.Type); ok && t.Channel() == message.SMS && id.VerifiedAt != nil {
			return flow.ProofSMS, id, nil
		}
	}
	return flow.ProofNone, account.Identifier{}, nil
}

// CompleteReset sets the new password of a started reset (POST
// /v1/password-resets/{flowId}/complete). Factor is the second factor for ProofTOTP, Code the SMS
// code for ProofSMS. It formats and logs as its factor's kind only.
type CompleteReset struct {
	FlowID      uuid.UUID
	Token       flow.Secret
	NewPassword flow.Secret
	Factor      SecondFactorValue
	Code        flow.Secret
	Origin      string // the request's Origin header, empty when absent (TDD-04 §4.2)
	IP          netip.Addr
}

// String describes the request by its factor's kind.
func (c CompleteReset) String() string {
	return fmt.Sprintf("CompleteReset{flow: %s, factor: %s, code: %t}", c.FlowID, c.Factor.Kind(), c.Code != nil)
}

// GoString is String.
func (c CompleteReset) GoString() string { return c.String() }

// Format writes String for every verb.
func (c CompleteReset) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c CompleteReset) LogValue() slog.Value { return slog.StringValue(c.String()) }

// errResetWrongCode rolls back the change of a wrong second-factor code, whose failure is then
// counted in a transaction of its own.
var errResetWrongCode = errors.New("recovery: wrong second-factor code")

// Complete serves POST /v1/password-resets/{flowId}/complete (TDD-02 §6 step 3). In order: L-12;
// the token must find the open reset flowId, started, of an account that may reset, else the same
// CHALLENGE_CLOSED (I-20); the proof fields must be the ones the state's proof needs
// (VALIDATION_FAILED); L-11 when a proof is needed; the policy, then the hash, before any
// transaction (G-4). An SMS code is verified in a transaction of its own (verifySMS), which
// commits a wrong try (I-4). Then one transaction locks the account, its throttle rows, the flow
// and its challenges (G-5), decides the proof again (a different one is CHALLENGE_CLOSED, so a
// TOTP factor confirmed since start is still asked for, D-10), verifies a TOTP or recovery code,
// consumes the link, completes the flow, stores the password, revokes every session and writes
// the notice, the event and the audit; the throttles were cleared when their rows were locked, and
// status and TOTP factor stay as they are. A wrong TOTP or recovery code rolls it all back and is
// counted by SecondFactor.Fail.
func (r *Recovery) Complete(ctx context.Context, cmd CompleteReset) error {
	const op = "complete password reset"
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditResetComplete, IP: cmd.IP,
		Details: map[string]any{"factor": string(cmd.Factor.Kind()), "code": cmd.Code != nil}}
	if err := r.d.Limits.CheckIP(ctx, RuleVerifyIP, cmd.IP); err != nil {
		return err // not audited: the per-IP limits bound the volume, not audit rows
	}
	f, link, a, err := r.findLink(ctx, cmd.Token)
	st, ok := f.State.(flow.PasswordResetState)
	if err == nil && (f.ID != cmd.FlowID || !ok || !st.Started) {
		err = challengeClosed()
	}
	if err != nil {
		return r.fail(ctx, entry, op, err)
	}
	entry.AccountID = f.AccountID
	entry.withFlow(f)
	if err := r.o.Origins.Check(f.ClientID, cmd.Origin); err != nil {
		return r.fail(ctx, entry, op, err)
	}
	if err := proofFields(st.Proof, cmd); err != nil {
		return r.fail(ctx, entry, op, err)
	}
	if st.Proof != flow.ProofNone {
		if err := r.d.Factors.Limited(a); err != nil {
			return r.fail(ctx, entry, op, err)
		}
	}
	ids, err := r.d.Accounts.Identifiers(ctx, a.ID)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	var variants []string
	for _, id := range ids {
		variants = append(variants, r.d.Registry.Variants(id.Type, id.Value)...)
	}
	if reasons := password.Check(cmd.NewPassword, variants, r.o.Password); len(reasons) > 0 {
		return r.fail(ctx, entry, op, password.Rejected(reasons))
	}
	phc, kid, err := r.d.Hasher.Hash(ctx, cmd.NewPassword)
	if err != nil {
		return r.fail(ctx, entry, op, err)
	}
	if st.Proof == flow.ProofSMS {
		answer, err := r.verifySMS(ctx, f, link, cmd.Code)
		if err != nil {
			return fmt.Errorf("%s: %w", op, err)
		}
		if answer != nil {
			return r.fail(ctx, entry, op, answer)
		}
	}
	var answer error
	err = r.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		l, miss, err := r.lock(ctx, f, link, func(ctx context.Context, a account.Account) error {
			return r.d.Throttles.ResetAll(ctx, a.ID) // a password reset clears every bucket (TDD-07 §4)
		})
		if err != nil {
			return err
		}
		if miss != nil {
			answer = miss
			return errResetSkip
		}
		proof, phone, err := r.decide(ctx, l.account)
		if err != nil {
			return err
		}
		if proof != st.Proof {
			answer = challengeClosed()
			return errResetSkip
		}
		passed := resetFactor(proof, flow.SecondNone)
		switch proof {
		case flow.ProofTOTP:
			if answer = r.d.Factors.Limited(l.account); answer != nil {
				return errResetSkip
			}
			second, ok, err := r.d.Factors.Verify(ctx, l.account, cmd.Factor)
			if err != nil {
				return err
			}
			if !ok {
				return errResetWrongCode
			}
			passed = resetFactor(proof, second)
		case flow.ProofSMS:
			if !l.consumedStepUp(phone.ID) {
				answer = challengeClosed()
				return errResetSkip
			}
		}
		if ok, err := r.d.Flows.CloseChallenge(ctx, link.ID, true); err != nil {
			return err
		} else if !ok {
			answer = challengeClosed()
			return errResetSkip
		}
		if err := r.d.Flows.Complete(ctx, f.ID); err != nil {
			return err
		}
		if err := r.d.Accounts.SetPassword(ctx, l.account.ID, phc, kid); err != nil {
			return err
		}
		// A sign-in past its first factor passed the old password: it must not end in a session.
		if _, err := r.d.Flows.CancelOpen(ctx, l.account.ID, flow.KindSignIn, flow.ClosePasswordChanged); err != nil {
			return err
		}
		revoked, err := r.d.Sessions.RevokeAll(ctx, l.account.ID, session.RevokePasswordReset)
		if err != nil {
			return err
		}
		skip, err := r.d.Notices.Send(ctx, l.account, Notice{Purpose: message.NoticePasswordChanged,
			Variables: map[string]any{"occurred_at": r.d.Clock.Now().Format(time.RFC3339), "how": "reset"}})
		if err != nil {
			return err
		}
		if err := r.d.Outbox.Event(ctx, EventPasswordReset, l.account.ID, PasswordReset{
			AccountID: l.account.ID, SecondFactor: passed, Actor: AccountActor(l.account.ID)}); err != nil {
			return err
		}
		e := entry
		e.Outcome = OutcomeSuccess
		e.Details = map[string]any{"flow_id": f.ID.String(), "kind": string(f.Kind), "second_factor": string(passed),
			"sessions_revoked": revoked}
		if skip != "" {
			e.Details["notice_skipped"] = string(skip)
		}
		return r.d.Audit.Write(ctx, e)
	})
	switch {
	case err == errResetWrongCode: //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		failure, ferr := r.d.Factors.Fail(ctx, f.AccountID, &f)
		if ferr != nil {
			return fmt.Errorf("%s: %w", op, ferr)
		}
		return r.fail(ctx, entry, op, r.d.Factors.Answer(failure, true))
	case err == errResetSkip: //nolint:errorlint // as above
		return r.fail(ctx, entry, op, answer)
	case err != nil:
		return fmt.Errorf("%s: %w", op, err)
	}
	return nil
}

// proofFields checks that the request carries exactly the proof p needs: one second factor (a
// TOTP or a recovery code, not both) for totp, a code for sms, neither for none.
func proofFields(p flow.Proof, cmd CompleteReset) error {
	factor := cmd.Factor.TOTP != nil || cmd.Factor.RecoveryCode != nil
	code := cmd.Code != nil
	switch {
	case cmd.Factor.TOTP != nil && cmd.Factor.RecoveryCode != nil:
		return invalidField("second_factor", domain.FieldNotAllowed) // one of the two, never both
	case p == flow.ProofTOTP && cmd.Factor.Kind() == flow.SecondNone:
		return invalidField("second_factor", domain.FieldRequired)
	case p == flow.ProofSMS && !code:
		return invalidField("code", domain.FieldRequired)
	case p != flow.ProofTOTP && factor:
		return invalidField("second_factor", domain.FieldNotAllowed)
	case p != flow.ProofSMS && code:
		return invalidField("code", domain.FieldNotAllowed)
	}
	return nil
}

// consumedStepUp reports whether the flow has a consumed reset_step_up challenge to phoneID: the
// SMS proof passed (verifySMS).
func (l lockedReset) consumedStepUp(phoneID uuid.UUID) bool {
	for _, ch := range l.challenges {
		if ch.Purpose == flow.PurposeResetStepUp && ch.IdentifierID != nil && *ch.IdentifierID == phoneID && ch.ConsumedAt != nil {
			return true
		}
	}
	return false
}

// resetFactor names the proof a reset passed for account.password_reset: the second factor's kind
// for totp (a TOTP or a recovery code), else the proof itself.
func resetFactor(p flow.Proof, second flow.SecondFactor) ResetFactor {
	switch {
	case p == flow.ProofTOTP && second == flow.SecondRecoveryCode:
		return ResetFactorRecoveryCode
	case p == flow.ProofTOTP:
		return ResetFactorTOTP
	case p == flow.ProofSMS:
		return ResetFactorSMS
	}
	return ResetFactorNone
}

// verifySMS checks the step-up code of reset f in a transaction of its own (TDD-02 §2.2): under
// the account, flow and challenge locks it decides the proof again (still sms, to the same phone),
// checks L-11, counts the try on the open step-up challenge (I-4), and consumes it on a match. A
// wrong try commits, closing the challenge at max_attempts; its failure is then counted by
// SecondFactor.Fail (L-11, L-10), and the answer is RATE_LIMITED when that try reached L-11, else
// CHALLENGE_CLOSED when the challenge or the flow closed, else CODE_INVALID with the fewer attempts
// left. A challenge consumed already passes without the code: the code was proven by a request
// with the same link token, whose change then failed, and the retry still needs the token and a
// change transaction that finds the link open (TDD-02 §6). answer is the refusal; err a store
// failure.
func (r *Recovery) verifySMS(ctx context.Context, f flow.Flow, link flow.ChallengeRecord, code flow.Secret) (answer, err error) {
	var (
		wrongTry, exhausted bool
		challengeLeft       int
	)
	err = r.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		l, miss, err := r.lock(ctx, f, link, nil)
		if err != nil {
			return err
		}
		if miss != nil {
			answer = miss
			return errResetSkip
		}
		proof, phone, err := r.decide(ctx, l.account)
		if err != nil {
			return err
		}
		if proof != flow.ProofSMS {
			answer = challengeClosed()
			return errResetSkip
		}
		if answer = r.d.Factors.Limited(l.account); answer != nil {
			return errResetSkip
		}
		if l.consumedStepUp(phone.ID) {
			return nil
		}
		ch, ok := l.openStepUp(phone.ID, r.d.Clock.Now())
		if !ok {
			answer = challengeClosed()
			return errResetSkip
		}
		matched := subtle.ConstantTimeCompare(r.d.MAC.OTP(ch.ID, code), ch.SecretMAC) == 1
		v := flow.Verify(ch.Challenge, matched, r.d.Clock.Now())
		if v.Outcome == flow.Closed {
			answer = challengeClosed()
			return errResetSkip
		}
		attempts, ok, err := r.d.Flows.Attempt(ctx, ch.ID)
		if err != nil {
			return err
		}
		if !ok {
			answer = challengeClosed()
			return errResetSkip
		}
		switch v.Outcome {
		case flow.Wrong:
			wrongTry, challengeLeft = true, ch.MaxAttempts-attempts
			return nil // commit: the try counts (I-4)
		case flow.Exhausted:
			wrongTry, exhausted = true, true
			_, err := r.d.Flows.CloseChallenge(ctx, ch.ID, false)
			return err
		}
		if ok, err := r.d.Flows.CloseChallenge(ctx, ch.ID, true); err != nil {
			return err
		} else if !ok {
			answer = challengeClosed()
			return errResetSkip
		}
		return nil
	})
	if err == errResetSkip { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		return answer, nil
	}
	if err != nil || !wrongTry {
		return nil, err
	}
	failure, err := r.d.Factors.Fail(ctx, f.AccountID, &f)
	if err != nil {
		return nil, err
	}
	answer = r.d.Factors.Answer(failure, true)
	if exhausted && !hasCode(answer, domain.CodeRateLimited) {
		return challengeClosed(), nil
	}
	var de *domain.Error
	if errors.As(answer, &de) && de.AttemptsLeft != nil && challengeLeft < *de.AttemptsLeft {
		left := challengeLeft
		de.AttemptsLeft = &left
	}
	return answer, nil
}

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
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/password"
)

// RegistrationClient is what registration needs of a configured client (SDD D-6).
type RegistrationClient struct {
	ID               string
	SelfRegistration bool
	DefaultRoles     []string // granted when a registration through the client completes
}

// RegistrationOptions are the registration settings from configuration. The resend rules are the
// challenges' (Challenges.ResendRules).
type RegistrationOptions struct {
	// Clients are the configured clients, by id.
	Clients map[string]RegistrationClient
	// Origins are the clients' own origins (TDD-04 §4.2).
	Origins ClientOrigins
	// Locales are locales.allowed.
	Locales []string
	// FlowTTL is flows.pending_registration_ttl; above 0.
	FlowTTL time.Duration
	// Password is the password policy.
	Password password.Policy
	// FactorLimit is L-11, rate_limits.factor_failures: a limit and a window above 0.
	FactorLimit account.FactorLimit
}

// RegistrationDeps are the ports and components the registration steps use. Every field is
// required.
type RegistrationDeps struct {
	UnitOfWork UnitOfWork
	Accounts   Accounts
	Flows      Flows
	Challenges *Challenges
	Outbox     OutboxWriter
	Audit      AuditWriter
	Hasher     PasswordHasher
	Registry   *identifier.Registry
	Limits     *RateLimits
	Bots       BotDefence
	IDs        IDGenerator
	Clock      Clock
	Rand       io.Reader // crypto/rand.Reader outside tests
	MAC        MAC
	Logger     *slog.Logger // for what cannot be answered or audited, such as a lost audit entry
	SignIn     SignInStepper
	// EmailChange confirms the links of email changes, which share the endpoint of ConfirmLink.
	EmailChange EmailChangeConfirmer
	Metrics     Metrics
}

// EmailChangeConfirmer confirms a link of an email change (TDD-02 §7.1): *IdentifierChange. f and
// ch are the open flow and link that ConfirmLink found, unlocked; it has counted the attempt and
// checked the Origin.
type EmailChangeConfirmer interface {
	ConfirmEmailLink(ctx context.Context, f flow.Flow, ch flow.ChallengeRecord, cmd ConfirmLink) (LinkConfirmed, error)
}

// SignInStepper decides a sign-in's second step after its first factor (TDD-03 §3.4), inside the
// caller's transaction: *SignIn. A refusal is answer; err is a failure.
type SignInStepper interface {
	AfterFirstFactor(ctx context.Context, p FirstFactorPassed) (res SignInResult, answer, err error)
}

// missing returns the names of the fields of d that are nil.
func (d RegistrationDeps) missing() []string {
	fields := []struct {
		name string
		nil  bool
	}{
		{"UnitOfWork", d.UnitOfWork == nil}, {"Accounts", d.Accounts == nil}, {"Flows", d.Flows == nil},
		{"Challenges", d.Challenges == nil}, {"Outbox", d.Outbox == nil}, {"Audit", d.Audit == nil},
		{"Hasher", d.Hasher == nil}, {"Registry", d.Registry == nil}, {"Limits", d.Limits == nil}, {"Bots", d.Bots == nil},
		{"IDs", d.IDs == nil}, {"Clock", d.Clock == nil}, {"Rand", d.Rand == nil}, {"MAC", d.MAC == nil},
		{"Logger", d.Logger == nil}, {"SignIn", d.SignIn == nil}, {"EmailChange", d.EmailChange == nil},
		{"Metrics", d.Metrics == nil},
	}
	var out []string
	for _, f := range fields {
		if f.nil {
			out = append(out, f.name)
		}
	}
	return out
}

// Registration is the registration flow (TDD-02 §3): start, verify an identifier by code or by
// link, and resend a verification. Each step hashes nothing and calls no network inside its one
// transaction (G-4), and takes its locks in the order account, flow, challenges (G-5). Every miss
// answers the same CHALLENGE_CLOSED (I-20). No identifier value, code, token, handle or password
// goes into an error, an event or an audit entry (G-6).
type Registration struct {
	d RegistrationDeps
	o RegistrationOptions
}

// NewRegistration returns the registration steps, or an error naming the missing dependencies or
// the bad option. It keeps its own copies of the options' clients and locales.
func NewRegistration(d RegistrationDeps, o RegistrationOptions) (*Registration, error) {
	if m := d.missing(); len(m) > 0 {
		return nil, fmt.Errorf("registration: missing %s", strings.Join(m, ", "))
	}
	if o.FlowTTL <= 0 {
		return nil, errors.New("registration: the flow lifetime must be above 0")
	}
	if o.FactorLimit.Limit < 1 || o.FactorLimit.Window <= 0 {
		return nil, errors.New("registration: the factor failure limit and window must be above 0")
	}
	o.Clients, o.Locales, o.Origins = maps.Clone(o.Clients), slices.Clone(o.Locales), o.Origins.clone()
	for id, c := range o.Clients {
		c.DefaultRoles = slices.Clone(c.DefaultRoles)
		o.Clients[id] = c
	}
	return &Registration{d: d, o: o}, nil
}

// The audit actions of the registration steps.
const (
	auditRegistrationStart    = "registration.start"
	auditRegistrationVerify   = "registration.verify"
	auditRegistrationResend   = "registration.resend"
	auditVerificationConfirm  = "verification_link.confirm"
	auditRegistrationComplete = "registration.complete"
)

// StartRegistration is a request to start a registration (POST /v1/registrations). It formats and
// logs as its client, locale and identifier types only: never the values, the display name or the
// password.
type StartRegistration struct {
	ClientID    string
	DisplayName string
	Locale      string
	Identifiers map[string]string // raw value by type
	Password    flow.Secret
	Origin      string // the request's Origin header, empty when absent (TDD-04 §4.2)
	IP          netip.Addr
}

// String describes the request without its personal or secret fields.
func (c StartRegistration) String() string {
	return fmt.Sprintf("StartRegistration{client: %s, locale: %s, types: %v}", c.ClientID, c.Locale,
		slices.Sorted(maps.Keys(c.Identifiers)))
}

// GoString is String.
func (c StartRegistration) GoString() string { return c.String() }

// Format writes String for every verb.
func (c StartRegistration) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c StartRegistration) LogValue() slog.Value { return slog.StringValue(c.String()) }

// RegistrationStarted is a started registration: the flow, its handle (returned once, stored as
// its SHA-256), the types still to verify and when the flow expires.
type RegistrationStarted struct {
	FlowID       uuid.UUID
	Handle       flow.Secret
	PendingTypes []string
	ExpiresAt    time.Time
}

// Start starts a registration (TDD-02 §3 steps 1–6). The checks run cheapest first: the client,
// L-4, bot defence, the locale, the identifiers, the SMS budget (L-13), values verified elsewhere, the password policy, then L-8 once
// per identifier; the password is hashed only after every one of them passed (TDD-07 §2), outside
// the transaction. Refusals by L-4 and L-8 are not audited; the others are. In the transaction:
// the pending account with its unverified identifiers and its password, the registration flow,
// and one verify_identifier challenge per identifier, by the type's method, each sent. A send the
// per-address limits refuse is skipped: the challenge stays open, unsent, for a resend (TDD-02 §3
// step 5), and the success audit names the unsent types. The SMS budget spent meanwhile is
// UNAVAILABLE and rolls everything back.
func (r *Registration) Start(ctx context.Context, cmd StartRegistration) (RegistrationStarted, error) {
	const op = "start registration"
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditRegistrationStart, ClientID: cmd.ClientID,
		IP: cmd.IP}
	if c, ok := r.o.Clients[cmd.ClientID]; !ok || !c.SelfRegistration {
		return RegistrationStarted{}, r.fail(ctx, entry, op, invalidField("client_id", domain.FieldUnknown))
	}
	if err := r.o.Origins.Check(cmd.ClientID, cmd.Origin); err != nil {
		return RegistrationStarted{}, r.fail(ctx, entry, op, err)
	}
	if err := r.d.Limits.CheckIP(ctx, RuleRegistrationIP, cmd.IP); err != nil {
		return RegistrationStarted{}, err // not audited: the per-IP limits bound the volume, not audit rows
	}
	if err := checkBot(ctx, r.d.Bots, BotCheck{Action: BotRegistration, ClientID: cmd.ClientID, Origin: cmd.Origin, IP: cmd.IP}); err != nil {
		return RegistrationStarted{}, r.fail(ctx, entry, op, err)
	}
	if !slices.Contains(r.o.Locales, cmd.Locale) {
		return RegistrationStarted{}, r.fail(ctx, entry, op, invalidField("locale", domain.FieldUnknown))
	}
	values, err := r.d.Registry.NormaliseSet(cmd.Identifiers)
	if err != nil {
		return RegistrationStarted{}, r.fail(ctx, entry, op, err)
	}
	types := slices.Sorted(maps.Keys(values))
	for _, t := range types {
		typ, _ := r.d.Registry.Type(t) // configured: NormaliseSet normalised by it
		if err := r.d.Challenges.SMSAvailable(ctx, typ.Channel()); err != nil {
			return RegistrationStarted{}, r.fail(ctx, entry, op, err)
		}
	}
	var variants []string
	for _, t := range types {
		if err := r.notTaken(ctx, t, values[t], uuid.Nil); hasCode(err, domain.CodeIdentifierTaken) {
			return RegistrationStarted{}, r.fail(ctx, entry, op, err)
		} else if err != nil {
			return RegistrationStarted{}, fmt.Errorf("%s: %w", op, err)
		}
		variants = append(variants, r.d.Registry.Variants(t, values[t])...)
	}
	if reasons := password.Check(cmd.Password, variants, r.o.Password); len(reasons) > 0 {
		return RegistrationStarted{}, r.fail(ctx, entry, op, password.Rejected(reasons))
	}
	for range types {
		if err := r.d.Limits.CheckIP(ctx, RuleSendIP, cmd.IP); err != nil {
			return RegistrationStarted{}, err
		}
	}
	hash, kid, err := r.d.Hasher.Hash(ctx, cmd.Password)
	if err != nil {
		return RegistrationStarted{}, r.fail(ctx, entry, op, err)
	}
	handle, err := flow.NewHandle(r.d.Rand)
	if err != nil {
		return RegistrationStarted{}, fmt.Errorf("%s: %w", op, err)
	}

	now := r.d.Clock.Now()
	expires := now.Add(r.o.FlowTTL)
	na := account.NewAccount{
		ID: r.d.IDs.New(), DisplayName: cmd.DisplayName, Locale: cmd.Locale, RegisteredVia: cmd.ClientID,
		Password: &account.PasswordCredential{Hash: hash, PepperKID: kid},
	}
	for _, t := range types {
		na.Identifiers = append(na.Identifiers, account.NewIdentifier{ID: r.d.IDs.New(), Type: t, Value: values[t]})
	}
	flowID := r.d.IDs.New()
	h := sha256.Sum256(handle)
	var answer error
	err = r.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		if err := r.d.Accounts.Create(ctx, na); err != nil {
			return err
		}
		a, err := r.d.Accounts.GetForUpdate(ctx, na.ID)
		if err != nil {
			return err
		}
		if err := r.d.Flows.Open(ctx, flow.NewFlow{
			ID: flowID, Kind: flow.KindRegistration, AccountID: a.ID, ClientID: cmd.ClientID, HandleHash: h[:],
			State: flow.RegistrationState{PendingTypes: types}, ExpiresAt: expires,
		}); err != nil {
			return err
		}
		var unsent []string
		for _, ni := range na.Identifiers {
			id := account.Identifier{ID: ni.ID, AccountID: a.ID, Type: ni.Type, Value: ni.Value}
			sent, err := r.openAndSend(ctx, a, flowID, id)
			if errors.Is(err, ErrSMSBudgetSpent) {
				answer = err
				return errRefused // roll back: no registration without its code (L-13)
			}
			if err != nil {
				return err
			}
			if !sent {
				unsent = append(unsent, ni.Type)
			}
		}
		entry.AccountID, entry.Outcome = a.ID, OutcomeSuccess
		entry.Details = map[string]any{"flow_id": flowID.String(), "kind": string(flow.KindRegistration)}
		if len(unsent) > 0 {
			entry.Details["unsent_types"] = unsent
		}
		countRegistration(ctx, r.d.Metrics, cmd.ClientID, RegistrationBegun)
		return r.d.Audit.Write(ctx, entry)
	})
	if err == errRefused { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		err = nil
	}
	if err := r.settle(ctx, entry, op, err, answer); err != nil {
		return RegistrationStarted{}, err
	}
	return RegistrationStarted{FlowID: flowID, Handle: handle, PendingTypes: types, ExpiresAt: expires}, nil
}

// openAndSend opens a verify_identifier challenge on id in the flow, by the type's method, and
// sends it. A send the per-address limits refuse is skipped: the challenge stays open and unsent,
// and sent is false. One over the SMS budget is an error, ErrSMSBudgetSpent, for the caller to roll
// the step back and answer.
func (r *Registration) openAndSend(ctx context.Context, a account.Account, flowID uuid.UUID, id account.Identifier) (sent bool, err error) {
	t, tok := r.d.Registry.Type(id.Type)
	p, pok := r.d.Registry.Policy(id.Type)
	if !tok || !pok {
		return false, fmt.Errorf("identifier type %q is not configured", id.Type)
	}
	ch, err := r.d.Challenges.OpenVerification(ctx, flowID, id, p.Verify)
	if err != nil {
		return false, err
	}
	err = r.d.Challenges.Send(ctx, a, ch, id, t.Channel())
	if hasCode(err, domain.CodeResendTooSoon, domain.CodeRateLimited) {
		return false, nil
	}
	return err == nil, err
}

// fail answers a step that did not go through. A refusal (refusal) is audited,
// outside any transaction, with its code (and the flow's id and kind once the flow was found),
// and returned alone; an audit entry that cannot be written is logged. Any other error is a
// failure, of the stores or for want of a hashing slot: it is returned wrapped with op, unaudited.
func (r *Registration) fail(ctx context.Context, e AuditEntry, op string, err error) error {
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
	if aerr := r.d.Audit.Write(ctx, e); aerr != nil {
		r.d.Logger.LogAttrs(ctx, slog.LevelError, "audit write failed",
			slog.String("action", e.Action), slog.String("code", string(de.Code)), slog.String("error", aerr.Error()))
	}
	return err
}

// settle ends a step after its transaction: err is the transaction's failure, answer the refusal
// it committed or rolled back with.
func (r *Registration) settle(ctx context.Context, e AuditEntry, op string, err, answer error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if answer != nil {
		return r.fail(ctx, e, op, answer)
	}
	return nil
}

// invalidField is VALIDATION_FAILED on one field.
func invalidField(field, code string) error {
	return &domain.Error{Code: domain.CodeValidationFailed, Detail: "the request has invalid fields",
		Fields: []domain.FieldError{{Field: field, Code: code}}}
}

// hasCode reports whether err is a *domain.Error with one of codes.
func hasCode(err error, codes ...domain.Code) bool {
	var de *domain.Error
	return errors.As(err, &de) && slices.Contains(codes, de.Code)
}

// VerifyRegistrationCode is a code for one identifier of a registration or invitation flow
// (POST /v1/registrations/{flowId}/verify).
type VerifyRegistrationCode struct {
	FlowID         uuid.UUID
	Handle         flow.Secret
	IdentifierType string
	Code           flow.Secret
	Origin         string // the request's Origin header, empty when absent (TDD-04 §4.2)
	IP             netip.Addr
}

// RegistrationProgress is what a flow still needs verified.
type RegistrationProgress struct {
	PendingTypes []string
}

// ResendRegistration asks for one identifier's verification again
// (POST /v1/registrations/{flowId}/resend).
type ResendRegistration struct {
	FlowID         uuid.UUID
	Handle         flow.Secret
	IdentifierType string
	Origin         string // the request's Origin header, empty when absent (TDD-04 §4.2)
	IP             netip.Addr
}

// ConfirmLink is an emailed link's token (POST /v1/verification-links/confirm).
type ConfirmLink struct {
	Token  flow.Secret
	Origin string // the request's Origin header, empty when absent (TDD-04 §4.2)
	IP     netip.Addr
}

// LinkConfirmed is a confirmed link: its purpose, its flow, whether the flow needs nothing more
// verified, and the types it still needs, nil for an email change, whose Complete says that the
// change applied. A resume link also gives the flow's new handle.
type LinkConfirmed struct {
	Purpose      flow.Purpose
	FlowID       uuid.UUID
	Complete     bool
	PendingTypes []string
	Handle       flow.Secret // resume only
	// Accepted is set for a resumed invitation only: whether it was accepted already.
	Accepted *bool
}

// locked is a flow with its account, flow and challenges locked, in that order (G-5).
type locked struct {
	account    account.Account
	flow       flow.Flow
	challenges []flow.ChallengeRecord // oldest first, as Flows.LockChallenges returns them
	ids        []account.Identifier   // the account's current identifiers
}

// lock locks f's account, f and its challenges, and reads the account's identifiers. It runs
// inside UnitOfWork.Do. A flow or account gone since it was found is the answer CHALLENGE_CLOSED,
// the same miss as any other (I-20); err is a failure of the stores.
func (r *Registration) lock(ctx context.Context, f flow.Flow) (l locked, answer, err error) {
	a, err := r.d.Accounts.GetForUpdate(ctx, f.AccountID)
	if hasCode(err, domain.CodeNotFound) {
		return locked{}, challengeClosed(), nil
	} else if err != nil {
		return locked{}, nil, err
	}
	lf, err := r.d.Flows.LockFlow(ctx, f)
	if hasCode(err, domain.CodeChallengeClosed) {
		return locked{}, challengeClosed(), nil
	} else if err != nil {
		return locked{}, nil, err
	}
	chs, err := r.d.Flows.LockChallenges(ctx, lf.ID)
	if err != nil {
		return locked{}, nil, err
	}
	ids, err := r.d.Accounts.Identifiers(ctx, a.ID)
	if err != nil {
		return locked{}, nil, err
	}
	return locked{account: a, flow: lf, challenges: chs, ids: ids}, nil, nil
}

// pending returns the identifier of type idType still to verify in the flow, with its newest
// verify_identifier challenge (the last, the challenges being oldest first); false when the type
// is not pending or has no challenge.
func (l locked) pending(idType string) (account.Identifier, flow.ChallengeRecord, bool) {
	if !slices.Contains(pendingTypes(l.flow.State), idType) {
		return account.Identifier{}, flow.ChallengeRecord{}, false
	}
	for _, id := range l.ids {
		if id.Type != idType || id.VerifiedAt != nil {
			continue
		}
		for i := len(l.challenges) - 1; i >= 0; i-- {
			c := l.challenges[i]
			if c.Purpose == flow.PurposeVerifyIdentifier && c.IdentifierID != nil && *c.IdentifierID == id.ID {
				return id, c, true
			}
		}
	}
	return account.Identifier{}, flow.ChallengeRecord{}, false
}

// challenge returns the locked challenge id.
func (l locked) challenge(id uuid.UUID) (flow.ChallengeRecord, bool) {
	for _, c := range l.challenges {
		if c.ID == id {
			return c, true
		}
	}
	return flow.ChallengeRecord{}, false
}

// identifier returns the account's current identifier id.
func (l locked) identifier(id uuid.UUID) (account.Identifier, bool) {
	for _, i := range l.ids {
		if i.ID == id {
			return i, true
		}
	}
	return account.Identifier{}, false
}

// findFlow finds the open registration or accepted invitation flow id under handle, which the
// steps after the start serve. Any other kind, or an invitation not accepted yet, is the same miss as
// no flow (I-20).
func (r *Registration) findFlow(ctx context.Context, id uuid.UUID, handle []byte) (flow.Flow, error) {
	h := sha256.Sum256(handle)
	f, err := r.d.Flows.Find(ctx, id, h[:])
	if err != nil {
		return flow.Flow{}, err
	}
	if (f.Kind != flow.KindRegistration && f.Kind != flow.KindInvitation) || unaccepted(f) {
		return flow.Flow{}, challengeClosed()
	}
	return f, nil
}

// VerifyCode verifies one identifier of a registration or invitation flow with the code sent to
// it (TDD-02 §2.2, §3). L-12 counts the attempt first. Every try counts (I-4): a wrong code is
// CODE_INVALID with the tries left, and the last wrong one closes the challenge
// (CHALLENGE_CLOSED). The right code consumes the challenge and verifies the identifier, unless
// another account verified the value first: then the challenge stays consumed and the answer is
// IDENTIFIER_TAKEN (I-1). Counted tries and a consumed challenge commit whatever the answer. A
// type verified by email_link, or an expired code, is CHALLENGE_CLOSED.
func (r *Registration) VerifyCode(ctx context.Context, cmd VerifyRegistrationCode) (RegistrationProgress, error) {
	const op = "verify registration code"
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditRegistrationVerify, IP: cmd.IP,
		Details: map[string]any{"identifier_type": cmd.IdentifierType}}
	if err := r.d.Limits.CheckIP(ctx, RuleVerifyIP, cmd.IP); err != nil {
		return RegistrationProgress{}, err
	}
	f, err := r.findFlow(ctx, cmd.FlowID, cmd.Handle)
	if err != nil {
		return RegistrationProgress{}, r.fail(ctx, entry, op, err)
	}
	entry.withFlow(f)
	if err := r.o.Origins.Check(f.ClientID, cmd.Origin); err != nil {
		return RegistrationProgress{}, r.fail(ctx, entry, op, err)
	}
	var (
		answer   error
		progress RegistrationProgress
	)
	err = r.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		l, miss, err := r.lock(ctx, f)
		if err != nil || miss != nil {
			answer = miss
			return err
		}
		id, ch, ok := l.pending(cmd.IdentifierType)
		if !ok || ch.Method == flow.MethodEmailLink {
			answer = challengeClosed()
			return nil
		}
		matched := subtle.ConstantTimeCompare(r.d.MAC.OTP(ch.ID, cmd.Code), ch.SecretMAC) == 1
		v := flow.Verify(ch.Challenge, matched, r.d.Clock.Now())
		if v.Outcome == flow.Closed { // closed, used up or expired: Attempt does not look at expires_at
			answer = v.Err()
			return nil
		}
		attempts, ok, err := r.d.Flows.Attempt(ctx, ch.ID)
		if err != nil {
			return err
		}
		if !ok {
			answer = challengeClosed()
			return nil
		}
		switch v.Outcome {
		case flow.Wrong:
			r.d.Challenges.counted(ctx, ch.Purpose, ChallengeWrong)
			left := ch.MaxAttempts - attempts
			answer = &domain.Error{Code: domain.CodeCodeInvalid, Detail: "the code is wrong", AttemptsLeft: &left}
			return nil // commit: the try counts
		case flow.Exhausted:
			if err := r.d.Challenges.exhaust(ctx, ch); err != nil {
				return err
			}
			answer = challengeClosed()
			return nil
		}
		progress.PendingTypes, answer, err = r.verified(ctx, l, id, ch)
		if err != nil || answer != nil {
			return err
		}
		return r.auditSuccess(ctx, entry, l.account.ID)
	})
	if err := r.settle(ctx, entry, op, err, answer); err != nil {
		return RegistrationProgress{}, err
	}
	return progress, nil
}

// verified consumes ch and verifies id, the challenge's identifier, then drops its type from the
// flow's pending types and emits account.identifier_verified. It returns the pending types left.
// Otherwise answer is CHALLENGE_CLOSED when the challenge has closed already or the identifier is
// no longer current, or IDENTIFIER_TAKEN when another account holds the value verified; both
// commit, the challenge staying consumed for the latter. err is a failure of the stores, which
// rolls the step back.
func (r *Registration) verified(ctx context.Context, l locked, id account.Identifier, ch flow.ChallengeRecord) (pending []string, answer, err error) {
	ok, err := r.d.Challenges.consume(ctx, ch)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, challengeClosed(), nil
	}
	switch err := r.d.Accounts.VerifyIdentifier(ctx, id.ID); {
	case hasCode(err, domain.CodeIdentifierTaken):
		return nil, err, nil
	case hasCode(err, domain.CodeNotFound):
		return nil, challengeClosed(), nil
	case err != nil:
		return nil, nil, err
	}
	state := withVerified(l.flow.State, id.Type)
	if err := r.d.Flows.Update(ctx, l.flow.ID, state, l.flow.Attempts); err != nil {
		return nil, nil, err
	}
	if err := r.d.Outbox.Event(ctx, EventIdentifierVerified, l.account.ID, IdentifierVerified{
		AccountID: l.account.ID, IdentifierID: id.ID, IdentifierType: id.Type, Actor: AccountActor(l.account.ID),
	}); err != nil {
		return nil, nil, err
	}
	return pendingTypes(state), nil, nil
}

// Resend sends one identifier's verification again (TDD-02 §2.4): the open challenge, at most once
// per otp.resend_after; a new challenge with a new secret once it has expired, or once the
// cooldown after its attempts ran out has passed. L-8 counts the request first, and the
// per-address limits (L-7, L-9) apply to the send. Too soon, or during the cooldown, is
// RESEND_TOO_SOON; a type not pending, or a challenge consumed or closed with its flow, is
// CHALLENGE_CLOSED. A send the limits refuse rolls the step back, a replaced challenge included.
func (r *Registration) Resend(ctx context.Context, cmd ResendRegistration) error {
	const op = "resend registration verification"
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditRegistrationResend, IP: cmd.IP,
		Details: map[string]any{"identifier_type": cmd.IdentifierType}}
	if err := r.d.Limits.CheckIP(ctx, RuleSendIP, cmd.IP); err != nil {
		return err
	}
	f, err := r.findFlow(ctx, cmd.FlowID, cmd.Handle)
	if err != nil {
		return r.fail(ctx, entry, op, err)
	}
	entry.withFlow(f)
	if err := r.o.Origins.Check(f.ClientID, cmd.Origin); err != nil {
		return r.fail(ctx, entry, op, err)
	}
	var answer error
	err = r.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		l, miss, err := r.lock(ctx, f)
		if err != nil || miss != nil {
			answer = miss
			return err
		}
		id, ch, ok := l.pending(cmd.IdentifierType)
		t, configured := r.d.Registry.Type(cmd.IdentifierType)
		if !ok || !configured { // a type the policy dropped since cannot be sent to
			answer = challengeClosed()
			return nil
		}
		switch d := flow.DecideResend(ch.Challenge, r.d.Clock.Now(), r.d.Challenges.ResendRules()); d.Outcome {
		case flow.Reuse:
		case flow.NewChallenge:
			if ch.ClosedAt == nil {
				if err := r.d.Challenges.expire(ctx, ch); err != nil {
					return err
				}
			}
			if ch, err = r.d.Challenges.OpenVerification(ctx, l.flow.ID, id, ch.Method); err != nil {
				return err
			}
		default:
			answer = d.Err()
			return nil
		}
		if err := r.d.Challenges.Send(ctx, l.account, ch, id, t.Channel()); err != nil {
			if refusedSend(err) {
				answer = err
				return errRefused // roll back: a refused send changes nothing
			}
			return err
		}
		return r.auditSuccess(ctx, entry, l.account.ID)
	})
	if err == errRefused { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		err = nil
	}
	return r.settle(ctx, entry, op, err, answer)
}

// errRefused rolls back a transaction whose answer is a refusal that must not commit.
var errRefused = errors.New("refused")

// ConfirmLink confirms an emailed link (TDD-02 §3, §4, §7.1). L-12 counts the attempt first. Of the
// link purposes, it serves verify_identifier and resume itself, and gives the two of an email change
// to EmailChangeConfirmer once the Origin is checked; a token of another purpose or flow kind, or one
// that matches no open challenge, is CHALLENGE_CLOSED. A link has no attempt counter: a wrong
// token matches nothing (TDD-02 §2.2). Complete says whether the flow has nothing left
// to verify, and is false for an invitation not accepted yet.
// A resume link resumes the flow as a resume code does (VerifyResume), giving its new handle.
func (r *Registration) ConfirmLink(ctx context.Context, cmd ConfirmLink) (LinkConfirmed, error) {
	const op = "confirm verification link"
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditVerificationConfirm, IP: cmd.IP}
	if err := r.d.Limits.CheckIP(ctx, RuleVerifyIP, cmd.IP); err != nil {
		return LinkConfirmed{}, err
	}
	h := sha256.Sum256(cmd.Token)
	f, found, err := r.d.Flows.FindLink(ctx, h[:])
	emailChange := err == nil && f.Kind == flow.KindEmailChange &&
		(found.Purpose == flow.PurposeEmailChangeOld || found.Purpose == flow.PurposeEmailChangeNew)
	if err == nil && !emailChange && ((found.Purpose != flow.PurposeVerifyIdentifier && found.Purpose != flow.PurposeResume) ||
		(f.Kind != flow.KindRegistration && f.Kind != flow.KindInvitation) ||
		(found.Purpose == flow.PurposeVerifyIdentifier && unaccepted(f))) {
		err = challengeClosed()
	}
	if err != nil {
		return LinkConfirmed{}, r.fail(ctx, entry, op, err)
	}
	entry.withFlow(f)
	if found.Purpose == flow.PurposeResume {
		entry.Action = auditResume // a resume is audited as one, by link or by code
	}
	if emailChange {
		entry.Action = auditEmailChangeConfirm
	}
	if err := r.o.Origins.Check(f.ClientID, cmd.Origin); err != nil {
		return LinkConfirmed{}, r.fail(ctx, entry, op, err)
	}
	if emailChange {
		return r.d.EmailChange.ConfirmEmailLink(ctx, f, found, cmd)
	}
	var (
		answer error
		out    = LinkConfirmed{Purpose: found.Purpose, FlowID: f.ID}
	)
	err = r.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		l, miss, err := r.lock(ctx, f)
		if err != nil || miss != nil {
			answer = miss
			return err
		}
		// FindLink saw the challenge open; it may have closed or expired before the lock.
		ch, ok := l.challenge(found.ID)
		var id account.Identifier
		if ok && ch.IdentifierID != nil {
			id, ok = l.identifier(*ch.IdentifierID)
		}
		if !ok || ch.ClosedAt != nil || ch.End(r.d.Clock.Now()) != flow.EndOpen {
			answer = challengeClosed()
			return nil
		}
		if ch.Purpose == flow.PurposeResume {
			var res FlowResumed
			res, answer, err = r.resumeFlow(ctx, l, id, ch)
			out.PendingTypes, out.Handle, out.Accepted = res.PendingTypes, res.Handle, res.Accepted
		} else {
			out.PendingTypes, answer, err = r.verified(ctx, l, id, ch)
		}
		if err != nil || answer != nil {
			return err
		}
		out.Complete = len(out.PendingTypes) == 0 && (out.Accepted == nil || *out.Accepted)
		return r.auditSuccess(ctx, entry, l.account.ID)
	})
	if err := r.settle(ctx, entry, op, err, answer); err != nil {
		return LinkConfirmed{}, err
	}
	return out, nil
}

// auditSuccess writes e as a success about the account, in the transaction: the holder of the
// handle or link acts for the account.
func (r *Registration) auditSuccess(ctx context.Context, e AuditEntry, accountID uuid.UUID) error {
	e.AccountID, e.Outcome = accountID, OutcomeSuccess
	e.ActorKind, e.ActorID = ActorAccount, accountID.String()
	return r.d.Audit.Write(ctx, e)
}

// withFlow adds the flow's id and kind to the entry's details, and its client.
func (e *AuditEntry) withFlow(f flow.Flow) {
	if e.Details == nil {
		e.Details = map[string]any{}
	}
	e.Details["flow_id"], e.Details["kind"] = f.ID.String(), string(f.Kind)
	e.ClientID = f.ClientID
}

// pendingTypes returns the types a registration or invitation state still needs verified, never
// nil.
func pendingTypes(s flow.State) []string {
	var p []string
	switch st := s.(type) {
	case flow.RegistrationState:
		p = st.PendingTypes
	case flow.InvitationState:
		p = st.PendingTypes
	}
	if p == nil {
		return []string{}
	}
	return p
}

// withVerified returns the registration or invitation state s with idType verified.
func withVerified(s flow.State, idType string) flow.State {
	switch st := s.(type) {
	case flow.RegistrationState:
		return st.Verified(idType)
	case flow.InvitationState:
		st.PendingTypes = flow.RegistrationState{PendingTypes: st.PendingTypes}.Verified(idType).PendingTypes
		return st
	}
	return s
}

// challengeClosed is the answer to every miss (I-20), with the text flow.Verify gives.
func challengeClosed() error {
	return &domain.Error{Code: domain.CodeChallengeClosed, Detail: "the challenge is closed"}
}

// CompleteRegistration completes a registration or an accepted invitation (POST /v1/registrations/{flowId}/complete). It
// formats and logs without its handle.
// The contract's completeRegistration declares no User-Agent, so the session it creates has none.
type CompleteRegistration struct {
	FlowID uuid.UUID
	Handle flow.Secret
	Origin string // the request's Origin header, empty when absent (TDD-04 §4.2)
	IP     netip.Addr
}

// String describes the request without its handle.
func (c CompleteRegistration) String() string {
	return fmt.Sprintf("CompleteRegistration{flow: %s}", c.FlowID)
}

// GoString is String.
func (c CompleteRegistration) GoString() string { return c.String() }

// Format writes String for every verb.
func (c CompleteRegistration) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c CompleteRegistration) LogValue() slog.Value { return slog.StringValue(c.String()) }

// Complete completes a registration, or an accepted invitation, whose identifiers are all verified
// (TDD-02 §3, §8). One transaction locks the account, the flow and its challenges (G-5); the account
// must still be pending, else CHALLENGE_CLOSED, and the flow must have no
// pending type, else VERIFICATION_INCOMPLETE. It activates the account, grants the client's default
// roles, or keeps the invited ones with their grants, completes the flow, emits account.registered
// (an invitation's client_id is "invitation") and audits, then decides the sign-in's second step
// on the flow's client in the same transaction, the completion counting as a password first factor:
// MFA_ENROLMENT_REQUIRED on a client with mfa: required (no session, I-16), else the tokens.
func (r *Registration) Complete(ctx context.Context, cmd CompleteRegistration) (SignInResult, error) {
	const op = "complete registration"
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditRegistrationComplete, IP: cmd.IP}
	f, err := r.findFlow(ctx, cmd.FlowID, cmd.Handle)
	if hasCode(err, domain.CodeChallengeClosed) {
		return SignInResult{}, r.fail(ctx, entry, op, err)
	} else if err != nil {
		return SignInResult{}, fmt.Errorf("%s: %w", op, err) // a store failure: not audited
	}
	entry.withFlow(f)
	if err := r.o.Origins.Check(f.ClientID, cmd.Origin); err != nil {
		return SignInResult{}, r.fail(ctx, entry, op, err)
	}
	c, ok := r.o.Clients[f.ClientID]
	if !ok {
		return SignInResult{}, fmt.Errorf("%s: client %q is not configured", op, f.ClientID)
	}
	var (
		res    SignInResult
		answer error
		signIn bool // answer is the sign-in's, which counts as one
	)
	err = r.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		l, miss, err := r.lock(ctx, f)
		if err != nil {
			return err
		}
		// A refusal under the lock rolls back (errRefused), so it moves no version.
		switch {
		case miss != nil:
			answer = miss
		case l.account.Status != account.StatusPending:
			answer = challengeClosed()
		case len(pendingTypes(l.flow.State)) > 0:
			answer = &domain.Error{Code: domain.CodeVerificationIncomplete, Detail: "an identifier is not verified yet"}
		}
		if answer != nil {
			return errRefused
		}
		id := l.account.ID
		if err := r.d.Accounts.Activate(ctx, id); err != nil {
			return err
		}
		via, granted := c.ID, c.DefaultRoles
		if st, ok := l.flow.State.(flow.InvitationState); ok {
			// Granted at the invitation: SetRoles keeps each grant, and so who made it.
			via, granted = invitationVia, st.Roles
		}
		if err := r.d.Accounts.SetRoles(ctx, id, granted, ""); err != nil {
			return err
		}
		if err := r.d.Flows.Complete(ctx, l.flow.ID); err != nil {
			return err
		}
		roles := slices.Sorted(slices.Values(granted))
		if roles == nil {
			roles = []string{}
		}
		if err := r.d.Outbox.Event(ctx, EventRegistered, id, Registered{AccountID: id, ClientID: via, Roles: roles,
			Locale: l.account.Locale, Actor: AccountActor(id)}); err != nil {
			return err
		}
		a, err := r.d.Accounts.Get(ctx, id) // active now, in this transaction
		if err != nil {
			return err
		}
		if res, answer, err = r.d.SignIn.AfterFirstFactor(ctx, FirstFactorPassed{Account: a, ClientID: c.ID,
			First: flow.FirstFactorPassword, IP: cmd.IP}); err != nil {
			return err
		} else if answer != nil {
			signIn = true
			return errRefused
		}
		if s := res.Step; s != nil {
			entry.Details["step"], entry.Details["sign_in_flow_id"] = string(s.Code), s.FlowID.String()
		} else {
			entry.Details["session_id"] = res.Tokens.SessionID.String()
		}
		countRegistration(ctx, r.d.Metrics, f.ClientID, RegistrationDone)
		return r.auditSuccess(ctx, entry, id)
	})
	if err == errRefused { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		err = nil
		if signIn {
			countSignInRefusal(ctx, r.d.Metrics, c.ID, flow.StepFirstFactor, answer)
		}
	}
	if err := r.settle(ctx, entry, op, err, answer); err != nil {
		return SignInResult{}, err
	}
	return res, nil
}

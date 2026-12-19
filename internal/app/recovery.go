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

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/password"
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
	Challenges *Challenges // built with links.reset_ttl as LinkTTL: the link lives as long as the flow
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
	// Clients are the configured client ids: a link needs the client's link_base_url.
	Clients map[string]bool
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
	d RecoveryDeps
	o RecoveryOptions
}

// NewRecovery returns the password reset, or an error naming the missing dependencies or the bad
// option.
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
	if o.Via == "" {
		return nil, errors.New("recovery: no recovery identifier type")
	}
	if o.FlowTTL <= 0 {
		return nil, errors.New("recovery: the flow lifetime must be above 0")
	}
	if o.AccountLimit.Limit < 1 || o.AccountLimit.Window <= 0 {
		return nil, errors.New("recovery: the per-account limit needs a limit and a window above 0")
	}
	o.Clients = maps.Clone(o.Clients)
	return &Recovery{d: d, o: o}, nil
}

// RequestReset is a request for a reset link (POST /v1/password-resets). It formats and logs as
// its client only: never the value.
type RequestReset struct {
	ClientID string
	Value    string // raw, as typed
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
// account state (SDD §8.1): nil, except VALIDATION_FAILED for an unknown client and a store
// failure. After L-5 and L-8 (silent), a value of the recovery type that is a verified, current
// identifier of an active, suspended or banned account gets, in one transaction under the account
// lock, a password_reset flow with a reset_link challenge, sent; opening it replaces the
// account's open reset. The transaction rolls back, opening nothing, when it would send nothing:
// the account at L-6 (CountOpened) or the send refused by L-7 or L-9, so the previous link stays
// valid and only sent links count. A value matching no account still takes the address lock and
// counts its sends, so a miss does the same database work as a hit.
func (r *Recovery) Request(ctx context.Context, cmd RequestReset) error {
	const op = "request password reset"
	if !r.o.Clients[cmd.ClientID] {
		return r.fail(ctx, AuditEntry{ActorKind: ActorAnonymous, Action: auditResetRequest, ClientID: cmd.ClientID,
			IP: cmd.IP}, op, invalidField("client_id", domain.FieldUnknown))
	}
	if err := r.d.Limits.CheckIP(ctx, RuleResetIP, cmd.IP); err != nil {
		return nil //nolint:nilerr // always 202: the per-IP limit refuses silently (L-5)
	}
	if err := r.d.Limits.CheckIP(ctx, RuleSendIP, cmd.IP); err != nil {
		return nil //nolint:nilerr // as L-5 (L-8)
	}
	t, ok := r.d.Registry.Type(r.o.Via)
	if !ok {
		return fmt.Errorf("%s: recovery type %q is not configured", op, r.o.Via)
	}
	value, err := r.d.Registry.Normalise(r.o.Via, cmd.Value)
	if err != nil {
		return nil //nolint:nilerr // always 202 (TDD-02 §6 step 1)
	}
	id, err := r.d.Accounts.FindVerified(ctx, r.o.Via, value)
	if hasCode(err, domain.CodeNotFound) {
		err = r.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
			_, err := r.d.Challenges.SendBatch(ctx, r.o.Via, value, t.Channel(), nil)
			return err
		})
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
		a, err := r.d.Accounts.GetForUpdate(ctx, id.AccountID)
		if err != nil {
			return err
		}
		if !resettable(a.Status) {
			skipped = "status"
			return errResetSkip
		}
		cur, ok, err := r.currentVerified(ctx, a.ID, id.ID)
		if err != nil {
			return err
		}
		if !ok {
			skipped = "identifier"
			return errResetSkip
		}
		n, err := r.d.Flows.CountOpened(ctx, a.ID, flow.KindPasswordReset, r.o.AccountLimit.Window)
		if err != nil {
			return err
		}
		if n >= r.o.AccountLimit.Limit {
			skipped = "account_limit"
			return errResetSkip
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
		err = r.d.Challenges.Send(ctx, a, ch, cur, t.Channel())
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

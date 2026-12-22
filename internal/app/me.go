package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
)

// CurrentSession is the caller of a bearer operation, as the bearer middleware found it in a
// validated access token whose session is live (TDD-04 §1). Handlers copy it from the request
// context; app cannot import the middleware. Like the middleware's principal, it prints and logs
// without its ids.
type CurrentSession struct {
	AccountID  uuid.UUID
	SessionID  uuid.UUID
	ClientID   string
	Restricted bool // a restricted token, or an account suspended or banned now
}

const currentSessionText = "current session"

// String implements fmt.Stringer without the ids.
func (CurrentSession) String() string { return currentSessionText }

// GoString implements fmt.GoStringer without the ids.
func (CurrentSession) GoString() string { return currentSessionText }

// Format implements fmt.Formatter without the ids, for every verb.
func (CurrentSession) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, currentSessionText) }

// LogValue implements slog.LogValuer without the ids.
func (CurrentSession) LogValue() slog.Value { return slog.StringValue(currentSessionText) }

// MeDeps are the dependencies of Me.
type MeDeps struct {
	UnitOfWork UnitOfWork
	Accounts   Accounts
	Sessions   Sessions
	Outbox     OutboxWriter
	Audit      AuditWriter
	Registry   *identifier.Registry
	Logger     *slog.Logger
}

// MeOptions configure Me.
type MeOptions struct {
	// AllowedRoles are each client's allowed_roles: a profile's roles are the account's within
	// the caller's client's.
	AllowedRoles map[string][]string
	// Locales are locales.allowed.
	Locales []string
	// Origins are the clients' own origins (TDD-04 §4.2).
	Origins ClientOrigins
}

// Me serves the signed-in account's own operations: GET and PATCH /v1/me and GET
// /v1/me/sessions (TDD-04 §2).
type Me struct {
	d MeDeps
	o MeOptions
}

func (d MeDeps) missing() []string {
	var out []string
	for _, f := range []struct {
		name string
		nil  bool
	}{
		{"UnitOfWork", d.UnitOfWork == nil}, {"Accounts", d.Accounts == nil}, {"Sessions", d.Sessions == nil},
		{"Outbox", d.Outbox == nil}, {"Audit", d.Audit == nil}, {"Registry", d.Registry == nil}, {"Logger", d.Logger == nil},
	} {
		if f.nil {
			out = append(out, f.name)
		}
	}
	return out
}

// NewMe returns the use case, refusing a missing dependency.
func NewMe(d MeDeps, o MeOptions) (*Me, error) {
	if m := d.missing(); len(m) > 0 {
		return nil, fmt.Errorf("me: missing %s", strings.Join(m, ", "))
	}
	allowed := make(map[string][]string, len(o.AllowedRoles))
	for id, roles := range o.AllowedRoles {
		allowed[id] = slices.Clone(roles)
	}
	o.AllowedRoles, o.Locales, o.Origins = allowed, slices.Clone(o.Locales), o.Origins.clone()
	return &Me{d: d, o: o}, nil
}

// tokenInvalid answers a bearer request whose account can hold no token (pending or deleted):
// the middleware refuses those, so a deletion raced its check.
func tokenInvalid() error {
	return &domain.Error{Code: domain.CodeTokenInvalid, Detail: "The access token is invalid."}
}

// fullAccess re-checks, under the account lock, the status of the account of a bearer operation
// that does not accept a restricted token: an account that can hold no token is TOKEN_INVALID, a
// suspended or banned one ACCOUNT_RESTRICTED. The middleware refuses both from its own read, so
// either means a status change raced it.
func fullAccess(s account.Status) error {
	if account.Introspection(s) != account.IntrospectionActive {
		return tokenInvalid()
	}
	if s != account.StatusActive {
		return &domain.Error{Code: domain.CodeAccountRestricted, Detail: "Not available to a suspended or banned account."}
	}
	return nil
}

// MaskedIdentifier is one of the account's current identifiers as its owner sees it.
type MaskedIdentifier struct {
	Type       string
	Masked     string
	Verified   bool
	VerifiedAt *time.Time
}

// Profile is GET /v1/me's answer. It prints and logs without the display name and identifiers.
type Profile struct {
	AccountID              uuid.UUID
	DisplayName            string
	Status                 account.Status
	StatusUntil            *time.Time
	Roles                  []string
	Locale                 string
	Identifiers            []MaskedIdentifier
	MFAEnrolled            bool
	RecoveryCodesRemaining int
}

// String describes the profile without the display name and identifiers.
func (p Profile) String() string { return fmt.Sprintf("profile of a %s account", p.Status) }

// GoString is String.
func (p Profile) GoString() string { return p.String() }

// Format writes String for every verb.
func (p Profile) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, p.String()) }

// LogValue is String.
func (p Profile) LogValue() slog.Value { return slog.StringValue(p.String()) }

// SessionView is one live session in GET /v1/me/sessions.
type SessionView struct {
	ID         uuid.UUID
	ClientID   string
	CreatedAt  time.Time
	LastUsedAt time.Time
	UserAgent  string // empty when unknown
	Current    bool   // the caller's own session
}

// Get returns the caller's profile: the account's status now, its roles within the caller's
// client's allowed_roles (none unless active), its current identifiers masked, and its factors.
// It reads without a transaction or lock. An account that can hold no token is TOKEN_INVALID.
func (m *Me) Get(ctx context.Context, cur CurrentSession) (Profile, error) {
	a, err := m.d.Accounts.Get(ctx, cur.AccountID)
	if hasCode(err, domain.CodeNotFound) {
		return Profile{}, tokenInvalid()
	}
	if err != nil {
		return Profile{}, fmt.Errorf("me: read the account: %w", err)
	}
	if account.Introspection(a.Status) != account.IntrospectionActive {
		return Profile{}, tokenInvalid()
	}
	return m.profile(ctx, cur, a)
}

// unknownMask stands for an identifier whose type is no longer configured: its value is not shown.
const unknownMask = "•••"

// profile builds the profile of account a, read for cur, reading its roles, identifiers and
// factors in ctx's transaction if there is one.
func (m *Me) profile(ctx context.Context, cur CurrentSession, a account.Account) (Profile, error) {
	p := Profile{AccountID: a.ID, DisplayName: a.DisplayName, Status: a.Status, StatusUntil: a.StatusUntil,
		Locale: a.Locale, Roles: []string{}, Identifiers: []MaskedIdentifier{}}
	if a.Status == account.StatusActive {
		roles, err := m.d.Accounts.Roles(ctx, a.ID)
		if err != nil {
			return Profile{}, fmt.Errorf("me: read the roles: %w", err)
		}
		allowed := m.o.AllowedRoles[cur.ClientID]
		for _, r := range roles {
			if slices.Contains(allowed, r.Name) {
				p.Roles = append(p.Roles, r.Name)
			}
		}
		slices.Sort(p.Roles)
	}
	ids, err := m.d.Accounts.Identifiers(ctx, a.ID)
	if err != nil {
		return Profile{}, fmt.Errorf("me: read the identifiers: %w", err)
	}
	for _, id := range ids {
		masked := unknownMask
		if t, ok := m.d.Registry.Type(id.Type); ok {
			masked = t.Mask(id.Value)
		} else {
			m.d.Logger.LogAttrs(ctx, slog.LevelWarn, "me: identifier of a type not configured", slog.String("type", id.Type))
		}
		p.Identifiers = append(p.Identifiers, MaskedIdentifier{Type: id.Type, Masked: masked,
			Verified: id.VerifiedAt != nil, VerifiedAt: id.VerifiedAt})
	}
	factor, err := m.d.Accounts.TOTPFactor(ctx, a.ID)
	switch {
	case err == nil:
		p.MFAEnrolled = factor.ConfirmedAt != nil
	case !hasCode(err, domain.CodeNotFound):
		return Profile{}, fmt.Errorf("me: read the TOTP factor: %w", err)
	}
	if p.RecoveryCodesRemaining, err = m.d.Accounts.UnusedRecoveryCodes(ctx, a.ID); err != nil {
		return Profile{}, fmt.Errorf("me: count the recovery codes: %w", err)
	}
	return p, nil
}

// Sessions returns the caller's account's live sessions, newest first, marking the caller's own.
// It locks nothing.
func (m *Me) Sessions(ctx context.Context, cur CurrentSession) ([]SessionView, error) {
	list, err := m.d.Sessions.ListLive(ctx, cur.AccountID)
	if err != nil {
		return nil, fmt.Errorf("me: list the sessions: %w", err)
	}
	out := make([]SessionView, 0, len(list))
	for _, s := range list {
		out = append(out, SessionView{ID: s.ID, ClientID: s.ClientID, CreatedAt: s.CreatedAt, LastUsedAt: s.LastUsedAt,
			UserAgent: s.UserAgent, Current: s.ID == cur.SessionID})
	}
	return out, nil
}

// RequestMeta is what a bearer use case takes from the request besides its principal: the
// browser's Origin (TDD-04 §4.2) and the client IP for the audit. These operations declare no
// User-Agent, so their audit rows have none, as for completeRegistration.
type RequestMeta struct {
	Origin string
	IP     netip.Addr
}

// UpdateProfile is PATCH /v1/me: nil leaves a field as it is. It prints without the display name.
type UpdateProfile struct {
	DisplayName *string
	Locale      *string
	Meta        RequestMeta
}

// String describes the command without the display name.
func (c UpdateProfile) String() string {
	return fmt.Sprintf("update profile (display name %t, locale %t)", c.DisplayName != nil, c.Locale != nil)
}

// GoString is String.
func (c UpdateProfile) GoString() string { return c.String() }

// Format writes String for every verb.
func (c UpdateProfile) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// LogValue is String.
func (c UpdateProfile) LogValue() slog.Value { return slog.StringValue(c.String()) }

// auditProfileUpdate is the audit action of a profile change.
const auditProfileUpdate = "profile.update"

// errNoChange rolls back an update that changes nothing, so the account's version does not move.
var errNoChange = errors.New("me: nothing changed")

// Update changes the caller's display name and locale (PATCH /v1/me) and returns the profile.
// The Origin and the locale are checked first; then one transaction locks the account, refuses
// one that can hold no token (TOKEN_INVALID) or is suspended or banned now (ACCOUNT_RESTRICTED:
// the middleware's status read raced a change), keeps the fields whose value differs, stores
// them, emits account.profile_updated listing them, audits profile.update and builds the answer,
// so a committed change is never answered with an error. A command that changes nothing rolls
// back: no event, no audit, no version move. Refusals write nothing and are not audited.
func (m *Me) Update(ctx context.Context, cur CurrentSession, cmd UpdateProfile) (Profile, error) {
	if err := m.o.Origins.Check(cur.ClientID, cmd.Meta.Origin); err != nil {
		return Profile{}, err
	}
	if cmd.Locale != nil && !slices.Contains(m.o.Locales, *cmd.Locale) {
		return Profile{}, invalidField("locale", domain.FieldUnknown)
	}
	var out Profile
	err := m.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		a, err := m.d.Accounts.GetForUpdate(ctx, cur.AccountID)
		if hasCode(err, domain.CodeNotFound) {
			return tokenInvalid()
		}
		if err != nil {
			return err
		}
		if err := fullAccess(a.Status); err != nil {
			return err
		}
		var (
			change  account.ProfileChange
			changed []string
		)
		if cmd.DisplayName != nil && *cmd.DisplayName != a.DisplayName {
			change.DisplayName, changed = cmd.DisplayName, append(changed, "display_name")
		}
		if cmd.Locale != nil && *cmd.Locale != a.Locale {
			change.Locale, changed = cmd.Locale, append(changed, "locale")
		}
		if change.DisplayName != nil {
			a.DisplayName = *change.DisplayName
		}
		if change.Locale != nil {
			a.Locale = *change.Locale
		}
		if out, err = m.profile(ctx, cur, a); err != nil {
			return err
		}
		if len(changed) == 0 {
			return errNoChange
		}
		if err := m.d.Accounts.SetProfile(ctx, a.ID, change); err != nil {
			return err
		}
		if err := m.d.Outbox.Event(ctx, EventProfileUpdated, a.ID, ProfileUpdated{AccountID: a.ID, Changed: changed,
			Actor: AccountActor(a.ID)}); err != nil {
			return err
		}
		return m.d.Audit.Write(ctx, AuditEntry{AccountID: a.ID, ActorKind: ActorAccount, ActorID: a.ID.String(),
			Action: auditProfileUpdate, Outcome: OutcomeSuccess, ClientID: cur.ClientID, IP: cmd.Meta.IP,
			Details: map[string]any{"changed": changed}})
	})
	if err != nil && !errors.Is(err, errNoChange) {
		return Profile{}, err
	}
	return out, nil
}

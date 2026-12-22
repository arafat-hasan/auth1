package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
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
// context; app cannot import the middleware.
type CurrentSession struct {
	AccountID  uuid.UUID
	SessionID  uuid.UUID
	ClientID   string
	Restricted bool // a restricted session's token
}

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
// the middleware's check raced a deletion.
func tokenInvalid() error {
	return &domain.Error{Code: domain.CodeTokenInvalid, Detail: "The access token is invalid."}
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
	switch a.Status {
	case account.StatusActive, account.StatusSuspended, account.StatusBanned:
	default:
		return Profile{}, tokenInvalid()
	}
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
		masked := ""
		if t, ok := m.d.Registry.Type(id.Type); ok {
			masked = t.Mask(id.Value)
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

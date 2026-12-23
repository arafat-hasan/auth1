package app

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// invitationVia is an invited account's registered_via, and the client_id of its
// account.registered event (TDD-02 §8). No client has this id (config.Validate).
const invitationVia = "invitation"

// emailType is the identifier type an invitation goes to.
const emailType = "email"

// auditInvitationCreate is the audit action of an invitation, a service's or bootstrap's.
const auditInvitationCreate = "invitation.create"

// InvitationClient is what inviting to a configured client needs of it.
type InvitationClient struct {
	AllowedRoles []string
	// Links says whether the client has a link_base_url: without one it has no invitation link.
	Links bool
}

// InvitationOptions are the invitation settings from configuration.
type InvitationOptions struct {
	// Clients are the configured clients, by id; each is a client of the registration too.
	Clients map[string]InvitationClient
	// DefaultLocale is locales.default, one of the registration's locales.
	DefaultLocale string
	// Roles is roles.catalog.
	Roles []string
}

// InvitationDeps are the components of Invitations. Every field is required.
type InvitationDeps struct {
	Idempotency *Idempotency
	// Registration is the flow an accepted invitation continues as. Its ports, policy, locales and
	// origins, and its Challenges for the verifications opened at acceptance, are used here too.
	Registration *Registration
	// Challenges opens and sends the invitation links. Its LinkTTL is links.invitation_ttl, which
	// is the invitation flow's lifetime too.
	Challenges *Challenges
	Records    DirectoryStore
}

// Invitations creates invited accounts for backend services and accepts their invitations (SDD
// D-11, TDD-02 §8). An accepted invitation continues on Registration's steps.
type Invitations struct {
	d      InvitationDeps
	o      InvitationOptions
	r      *Registration
	writes serviceWrites
}

// NewInvitations returns the use case, or an error naming a missing dependency or a bad option.
func NewInvitations(d InvitationDeps, o InvitationOptions) (*Invitations, error) {
	var missing []string
	if d.Idempotency == nil {
		missing = append(missing, "Idempotency")
	}
	if d.Registration == nil {
		missing = append(missing, "Registration")
	}
	if d.Challenges == nil {
		missing = append(missing, "Challenges")
	}
	if d.Records == nil {
		missing = append(missing, "Records")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("invitations: missing %s", strings.Join(missing, ", "))
	}
	r := d.Registration
	if !slices.Contains(r.o.Locales, o.DefaultLocale) {
		return nil, fmt.Errorf("invitations: the default locale %q is not allowed", o.DefaultLocale)
	}
	o.Clients, o.Roles = maps.Clone(o.Clients), slices.Clone(o.Roles)
	for id, c := range o.Clients {
		if _, ok := r.o.Clients[id]; !ok {
			return nil, fmt.Errorf("invitations: client %q is not the registration's", id)
		}
		c.AllowedRoles = slices.Clone(c.AllowedRoles)
		o.Clients[id] = c
	}
	return &Invitations{d: d, o: o, r: r,
		writes: serviceWrites{idem: d.Idempotency, audit: r.d.Audit, logger: r.d.Logger}}, nil
}

// CreateInvitation invites Email to a new account with Roles, on the client ClientID
// (POST /v1/invitations). An empty Locale is the default one. It formats and logs without the email
// and the display name.
type CreateInvitation struct {
	Email       string // raw
	DisplayName string
	ClientID    string
	Roles       []string
	Locale      string
}

// String describes the invitation without its personal fields.
func (c CreateInvitation) String() string {
	return fmt.Sprintf("CreateInvitation{client: %s, roles: %v, locale: %s}", c.ClientID, c.Roles, c.Locale)
}

// GoString is String.
func (c CreateInvitation) GoString() string { return c.String() }

// Format writes String for every verb.
func (c CreateInvitation) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c CreateInvitation) LogValue() slog.Value { return slog.StringValue(c.String()) }

// inviter is who invites: a service, or auth1's bootstrap.
type inviter struct {
	kind     ActorKind
	id       string
	onBehalf string
}

// grantedBy is the inviter as account_roles records it, "<kind>:<id>".
func (i inviter) grantedBy() string { return string(i.kind) + ":" + i.id }

// Create invites an email for a backend service and renders the new account's record (TDD-02 §8).
// A refusal creates nothing. One by the send limits (RESEND_TOO_SOON, RATE_LIMITED) must be
// rendered as a 429, which leaves the key unused: nothing can send an unaccepted invitation
// again, so an invitation whose message does not go must not exist.
func (i *Invitations) Create(ctx context.Context, w ServiceWrite, cmd CreateInvitation, render RenderRecord) (IdempotentResponse, error) {
	var rec DirectoryRecord
	return i.writes.run(ctx, w, auditInvitationCreate, uuid.Nil, func(ctx context.Context) error {
		var err error
		rec, err = i.create(ctx, inviter{kind: ActorService, id: w.Caller.ID, onBehalf: w.Caller.Actor}, cmd)
		return err
	}, func(err error) (IdempotentResponse, error) { return render(rec, err) })
}

// create is the invitation itself, in the caller's transaction: the checks, the pending account
// with its unverified email, its roles and no password, the invitation flow, the challenge and its
// message, then the audit, and last the record. It emits no event: account.registered comes at
// completion. Any error must roll the transaction back.
func (i *Invitations) create(ctx context.Context, by inviter, cmd CreateInvitation) (DirectoryRecord, error) {
	email, err := i.check(ctx, &cmd)
	if err != nil {
		return DirectoryRecord{}, err
	}
	d := i.r.d
	na := account.NewAccount{
		ID: d.IDs.New(), DisplayName: cmd.DisplayName, Locale: cmd.Locale, RegisteredVia: invitationVia,
		Identifiers: []account.NewIdentifier{{ID: d.IDs.New(), Type: emailType, Value: email}},
		Roles:       cmd.Roles, GrantedBy: by.grantedBy(),
	}
	if err := d.Accounts.Create(ctx, na); err != nil {
		return DirectoryRecord{}, err
	}
	a, err := d.Accounts.GetForUpdate(ctx, na.ID)
	if err != nil {
		return DirectoryRecord{}, err
	}
	// The handle is given to nobody: until the invitation is accepted or resumed, only its link
	// reaches the flow.
	handle, err := flow.NewHandle(d.Rand)
	if err != nil {
		return DirectoryRecord{}, err
	}
	h := sha256.Sum256(handle)
	nf := flow.NewFlow{ID: d.IDs.New(), Kind: flow.KindInvitation, AccountID: a.ID, ClientID: cmd.ClientID, HandleHash: h[:],
		State:     flow.InvitationState{Roles: cmd.Roles, PendingTypes: i.pendingAtInvite()},
		ExpiresAt: d.Clock.Now().Add(i.d.Challenges.LinkTTL())}
	if err := d.Flows.Open(ctx, nf); err != nil {
		return DirectoryRecord{}, err
	}
	id := account.Identifier{ID: na.Identifiers[0].ID, AccountID: a.ID, Type: emailType, Value: email}
	ch, err := i.d.Challenges.OpenInvitation(ctx, nf.ID, id)
	if err != nil {
		return DirectoryRecord{}, err
	}
	t, _ := d.Registry.Type(emailType) // configured: check normalised by it
	if err := i.d.Challenges.Send(ctx, a, ch, id, t.Channel()); err != nil {
		return DirectoryRecord{}, err
	}
	if err := d.Audit.Write(ctx, AuditEntry{AccountID: a.ID, ActorKind: by.kind, ActorID: by.id, OnBehalf: by.onBehalf,
		Action: auditInvitationCreate, Outcome: OutcomeSuccess, ClientID: cmd.ClientID,
		Details: map[string]any{"flow_id": nf.ID.String(), "kind": string(nf.Kind), "roles": cmd.Roles}}); err != nil {
		return DirectoryRecord{}, err
	}
	return lockedRecord(ctx, i.d.Records, a.ID)
}

// check checks cmd and returns its normalised email. It makes the roles a sorted set and fills in
// the default locale. A role outside the client's allowed_roles is kept, for other clients (SDD
// D-6), but at least one must be allowed, or the person could never sign in there.
func (i *Invitations) check(ctx context.Context, cmd *CreateInvitation) (string, error) {
	c, ok := i.o.Clients[cmd.ClientID]
	switch {
	case !ok:
		return "", invalidField("client_id", domain.FieldUnknown)
	case !c.Links:
		return "", invalidField("client_id", domain.FieldNotAllowed)
	case len(cmd.Roles) == 0:
		return "", invalidField("roles", domain.FieldRequired)
	}
	cmd.Roles = without(cmd.Roles, nil)
	if len(without(cmd.Roles, i.o.Roles)) > 0 {
		return "", &domain.Error{Code: domain.CodeRoleUnknown, Detail: "a role is not in the catalogue"}
	}
	if len(without(cmd.Roles, c.AllowedRoles)) == len(cmd.Roles) {
		return "", invalidField("roles", domain.FieldNotAllowed)
	}
	if cmd.Locale == "" {
		cmd.Locale = i.o.DefaultLocale
	}
	if !slices.Contains(i.r.o.Locales, cmd.Locale) {
		return "", invalidField("locale", domain.FieldUnknown)
	}
	email, err := i.r.d.Registry.Normalise(emailType, cmd.Email)
	if err != nil {
		return "", err
	}
	if err := i.r.notTaken(ctx, emailType, email, uuid.Nil); err != nil {
		return "", err
	}
	return email, nil
}

// pendingAtInvite returns the types the invited account must verify: the email, and every other
// one the policy requires. Acceptance gives their values.
func (i *Invitations) pendingAtInvite() []string {
	types := []string{emailType}
	for _, t := range i.r.d.Registry.Types() {
		if p, _ := i.r.d.Registry.Policy(t); p.Required && t != emailType {
			types = append(types, t)
		}
	}
	slices.Sort(types)
	return types
}

// notTaken refuses, with IDENTIFIER_TAKEN, a value that an account other than own holds verified.
func (r *Registration) notTaken(ctx context.Context, idType, value string, own uuid.UUID) error {
	switch id, err := r.d.Accounts.FindVerified(ctx, idType, value); {
	case hasCode(err, domain.CodeNotFound), err == nil && id.AccountID == own:
		return nil
	case err != nil:
		return err
	}
	return &domain.Error{Code: domain.CodeIdentifierTaken, Detail: "an identifier is taken"}
}

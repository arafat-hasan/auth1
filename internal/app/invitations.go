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
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/password"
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
	// FlowTTL is links.invitation_ttl, how long an invitation and its link live.
	FlowTTL time.Duration
}

// InvitationDeps are the components of Invitations. Every field is required.
type InvitationDeps struct {
	Idempotency *Idempotency
	// Registration is the flow an accepted invitation continues as. Its ports, policy, locales and
	// origins, and its Challenges for the verifications opened at acceptance, are used here too.
	Registration *Registration
	// Challenges opens and sends the invitation links: not the registration's, as its LinkTTL must
	// be InvitationOptions.FlowTTL.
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
	if o.FlowTTL <= 0 {
		return nil, errors.New("invitations: the flow lifetime must be above 0")
	}
	if d.Challenges.LinkTTL() != o.FlowTTL {
		return nil, errors.New("invitations: the link lifetime must be the flow lifetime")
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
		ExpiresAt: d.Clock.Now().Add(i.o.FlowTTL)}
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
	countRegistration(ctx, d.Metrics, cmd.ClientID, RegistrationBegun)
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

// notTaken refuses, with IDENTIFIER_TAKEN, a value that an account other than own (uuid.Nil:
// any) holds verified.
func (r *Registration) notTaken(ctx context.Context, idType, value string, own uuid.UUID) error {
	switch id, err := r.d.Accounts.FindVerified(ctx, idType, value); {
	case hasCode(err, domain.CodeNotFound), err == nil && own != uuid.Nil && id.AccountID == own:
		return nil
	case err != nil:
		return err
	}
	return &domain.Error{Code: domain.CodeIdentifierTaken, Detail: "an identifier is taken"}
}

// auditInvitationAccept is the audit action of accepting an invitation.
const auditInvitationAccept = "invitation.accept"

// AcceptInvitation accepts an invitation (POST /v1/invitations/accept): by the token of its link
// or, without one, by the flow and handle a resume gave. Identifiers are the raw values of the
// other types, by type; an empty Locale keeps the invitation's. It formats and logs without its
// secrets and values.
type AcceptInvitation struct {
	Token       flow.Secret
	FlowID      uuid.UUID
	Handle      flow.Secret
	Password    flow.Secret
	Identifiers map[string]string
	Locale      string
	Origin      string // the request's Origin header, empty when absent (TDD-04 §4.2)
	IP          netip.Addr
}

// String describes the request without its personal or secret fields.
func (c AcceptInvitation) String() string {
	return fmt.Sprintf("AcceptInvitation{by link: %t, locale: %s, types: %v}", len(c.Token) > 0, c.Locale,
		slices.Sorted(maps.Keys(c.Identifiers)))
}

// GoString is String.
func (c AcceptInvitation) GoString() string { return c.String() }

// Format writes String for every verb.
func (c AcceptInvitation) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c AcceptInvitation) LogValue() slog.Value { return slog.StringValue(c.String()) }

// Accept accepts an invitation (TDD-02 §8): it verifies the invited email, unless a resume has,
// stores the password and the other identifiers, and opens and sends a verification for each. L-12
// counts the attempt first. The checks come before any transaction, the hash last (G-4): the
// Origin, the locale, the identifiers, values verified elsewhere, the password policy, and L-8 once
// per identifier to send to. The transaction locks the account, the flow and its challenges (G-5).
// A flow that is not an open invitation still to accept is CHALLENGE_CLOSED, whatever it is (I-20).
// Every refusal rolls back, so the invitation stays usable: IDENTIFIER_TAKEN on the email consumes
// nothing. The person then continues with Registration's steps under the handle returned.
func (i *Invitations) Accept(ctx context.Context, cmd AcceptInvitation) (RegistrationStarted, error) {
	const op = "accept invitation"
	d := i.r.d
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditInvitationAccept, IP: cmd.IP}
	if err := d.Limits.CheckIP(ctx, RuleVerifyIP, cmd.IP); err != nil {
		return RegistrationStarted{}, err
	}
	f, err := i.find(ctx, cmd)
	if err != nil {
		return RegistrationStarted{}, i.r.fail(ctx, entry, op, err)
	}
	entry.withFlow(f)
	if err := i.r.o.Origins.Check(f.ClientID, cmd.Origin); err != nil {
		return RegistrationStarted{}, i.r.fail(ctx, entry, op, err)
	}
	others, err := i.checkAccept(ctx, cmd, f)
	if err != nil {
		return RegistrationStarted{}, i.r.fail(ctx, entry, op, err)
	}
	types := slices.Sorted(maps.Keys(others))
	for range types {
		if err := d.Limits.CheckIP(ctx, RuleSendIP, cmd.IP); err != nil {
			return RegistrationStarted{}, err
		}
	}
	hash, kid, err := d.Hasher.Hash(ctx, cmd.Password)
	if err != nil {
		return RegistrationStarted{}, i.r.fail(ctx, entry, op, err)
	}
	handle, err := flow.NewHandle(d.Rand)
	if err != nil {
		return RegistrationStarted{}, fmt.Errorf("%s: %w", op, err)
	}

	out := RegistrationStarted{FlowID: f.ID, Handle: handle, PendingTypes: nonNilTypes(types), ExpiresAt: f.ExpiresAt}
	var answer error
	err = d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		l, miss, err := i.r.lock(ctx, f)
		if err != nil {
			return err
		}
		if answer = miss; answer != nil {
			return errRefused
		}
		var unsent []string
		if unsent, answer, err = i.accept(ctx, l, cmd, hash, kid, handle, others); err != nil {
			return err
		} else if answer != nil {
			return errRefused
		}
		if len(unsent) > 0 {
			entry.Details["unsent_types"] = unsent
		}
		return i.r.auditSuccess(ctx, entry, l.account.ID)
	})
	if err == errRefused { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		err = nil
	}
	if err := i.r.settle(ctx, entry, op, err, answer); err != nil {
		return RegistrationStarted{}, err
	}
	return out, nil
}

// find finds, without locks, the open invitation flow cmd names: by its invitation link, or by its
// id and handle. Anything else is CHALLENGE_CLOSED.
func (i *Invitations) find(ctx context.Context, cmd AcceptInvitation) (flow.Flow, error) {
	var (
		f   flow.Flow
		err error
	)
	if len(cmd.Token) > 0 {
		var ch flow.ChallengeRecord
		h := sha256.Sum256(cmd.Token)
		if f, ch, err = i.r.d.Flows.FindLink(ctx, h[:]); err == nil && ch.Purpose != flow.PurposeInvitation {
			err = challengeClosed()
		}
	} else {
		h := sha256.Sum256(cmd.Handle)
		f, err = i.r.d.Flows.Find(ctx, cmd.FlowID, h[:])
	}
	if err != nil {
		return flow.Flow{}, err
	}
	if !unaccepted(f) {
		return flow.Flow{}, challengeClosed()
	}
	return f, nil
}

// checkAccept checks what the person gave to accept f and returns the normalised values of the
// identifiers other than the email. Nothing is locked, so accept decides again what may change.
func (i *Invitations) checkAccept(ctx context.Context, cmd AcceptInvitation, f flow.Flow) (map[string]string, error) {
	if cmd.Locale != "" && !slices.Contains(i.r.o.Locales, cmd.Locale) {
		return nil, invalidField("locale", domain.FieldUnknown)
	}
	if _, ok := cmd.Identifiers[emailType]; ok {
		return nil, invalidField("identifiers."+emailType, domain.FieldNotAllowed)
	}
	ids, err := i.r.d.Accounts.Identifiers(ctx, f.AccountID)
	if err != nil {
		return nil, err
	}
	email, ok := currentOf(ids, emailType)
	if !ok {
		return nil, challengeClosed()
	}
	all := maps.Clone(cmd.Identifiers)
	if all == nil {
		all = map[string]string{}
	}
	all[emailType] = email.Value
	values, err := i.r.d.Registry.NormaliseSet(all)
	if err != nil {
		return nil, err
	}
	var variants []string
	for _, t := range slices.Sorted(maps.Keys(values)) {
		if err := i.r.notTaken(ctx, t, values[t], f.AccountID); err != nil {
			return nil, err
		}
		variants = append(variants, i.r.d.Registry.Variants(t, values[t])...)
	}
	if reasons := password.Check(cmd.Password, variants, i.r.o.Password); len(reasons) > 0 {
		return nil, password.Rejected(reasons)
	}
	delete(values, emailType)
	return values, nil
}

// accept makes the acceptance's writes on the locked flow l, and returns the types whose
// verification the send limits refused. answer is the refusal, for the caller to roll back; err a
// failure of the stores.
func (i *Invitations) accept(ctx context.Context, l locked, cmd AcceptInvitation, hash, kid string, handle flow.Secret,
	others map[string]string,
) (unsent []string, answer, err error) {
	d, a := i.r.d, l.account
	st, ok := l.flow.State.(flow.InvitationState)
	email, found := currentOf(l.ids, emailType)
	ch, open := l.invitation()
	switch {
	case !ok || st.Accepted, a.Status != account.StatusPending, !found, !open, ch.End(d.Clock.Now()) != flow.EndOpen:
		return nil, challengeClosed(), nil
	case len(cmd.Token) == 0 && email.VerifiedAt == nil:
		// Only a resume gives a handle before acceptance, and it verifies the email: without that,
		// this handle proves nothing about the mailbox.
		return nil, challengeClosed(), nil
	}
	if email.VerifiedAt == nil {
		switch err := d.Accounts.VerifyIdentifier(ctx, email.ID); {
		case hasCode(err, domain.CodeIdentifierTaken):
			return nil, err, nil
		case err != nil:
			return nil, nil, err
		}
		if err := d.Outbox.Event(ctx, EventIdentifierVerified, a.ID, IdentifierVerified{AccountID: a.ID,
			IdentifierID: email.ID, IdentifierType: emailType, Actor: AccountActor(a.ID)}); err != nil {
			return nil, nil, err
		}
	}
	if err := d.Accounts.SetPassword(ctx, a.ID, hash, kid); err != nil {
		return nil, nil, err
	}
	if cmd.Locale != "" && cmd.Locale != a.Locale {
		if err := d.Accounts.SetProfile(ctx, a.ID, account.ProfileChange{Locale: &cmd.Locale}); err != nil {
			return nil, nil, err
		}
		a.Locale = cmd.Locale // the verifications go in it
	}
	types := slices.Sorted(maps.Keys(others))
	st.Accepted, st.PendingTypes = true, nonNilTypes(types)
	if err := d.Flows.Update(ctx, l.flow.ID, st, l.flow.Attempts); err != nil {
		return nil, nil, err
	}
	h := sha256.Sum256(handle)
	if err := d.Flows.ReplaceHandle(ctx, l.flow.ID, h[:]); err != nil {
		return nil, nil, err
	}
	if closed, err := d.Flows.CloseChallenge(ctx, ch.ID, true); err != nil {
		return nil, nil, err
	} else if !closed {
		return nil, challengeClosed(), nil
	}
	for _, t := range types {
		id := account.Identifier{ID: d.IDs.New(), AccountID: a.ID, Type: t, Value: others[t]}
		if err := d.Accounts.AddIdentifier(ctx, a.ID, account.NewIdentifier{ID: id.ID, Type: t, Value: id.Value}); err != nil {
			return nil, nil, err
		}
		sent, err := i.r.openAndSend(ctx, a, l.flow.ID, id)
		if errors.Is(err, ErrSMSBudgetSpent) {
			return nil, err, nil // not accepted without its code (L-13)
		}
		if err != nil {
			return nil, nil, err
		}
		if !sent {
			unsent = append(unsent, t)
		}
	}
	return unsent, nil, nil
}

// invitation returns the flow's invitation challenge, false when it has closed.
func (l locked) invitation() (flow.ChallengeRecord, bool) {
	for _, c := range l.challenges {
		if c.Purpose == flow.PurposeInvitation && c.ClosedAt == nil {
			return c, true
		}
	}
	return flow.ChallengeRecord{}, false
}

// unaccepted reports whether f is an invitation not accepted yet. Until it is, it can only be
// accepted or resumed (TDD-02 §8). The pending types do not say so, as a resume verifies the invited
// email while the account has no password. A flow found accepted stays so, and accepting replaces
// the handle, so what a finder returned decides without a lock.
func unaccepted(f flow.Flow) bool {
	st, ok := f.State.(flow.InvitationState)
	return ok && !st.Accepted
}

// currentOf returns the identifier of type idType among ids, an account's current ones.
func currentOf(ids []account.Identifier, idType string) (account.Identifier, bool) {
	for _, id := range ids {
		if id.Type == idType {
			return id, true
		}
	}
	return account.Identifier{}, false
}

// nonNilTypes returns types, empty rather than nil.
func nonNilTypes(types []string) []string {
	if types == nil {
		return []string{}
	}
	return types
}

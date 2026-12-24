package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// The audit actions of account control (TDD-05 §6).
const (
	auditSetStatus      = "account.set_status"
	auditSetRoles       = "account.set_roles"
	auditRevokeSessions = "account.revoke_sessions"
)

// AccountControlDeps are the dependencies of AccountControl.
type AccountControlDeps struct {
	Idempotency *Idempotency
	Accounts    Accounts
	Flows       Flows
	Sessions    Sessions
	Outbox      OutboxWriter
	Notices     *Notices
	Records     DirectoryStore
	Audit       AuditWriter
	Clock       Clock
	Logger      *slog.Logger
}

// AccountControlOptions configure AccountControl.
type AccountControlOptions struct {
	// ReasonCodes is statuses.reason_codes.
	ReasonCodes []string
	// Roles is roles.catalog.
	Roles []string
	// RevokeOnRoleRemoval is roles.revoke_sessions_on_removal.
	RevokeOnRoleRemoval bool
}

// AccountControl changes accounts for backend services (SDD D-14, TDD-05 §6). The caller
// middleware has checked the operation's scope. Each operation runs through serviceWrites.run: one
// transaction that takes the idempotency key, then the account (G-5), decides, writes the change
// with its events and audit entry, and last reads the record it answers with, if any.
type AccountControl struct {
	d      AccountControlDeps
	o      AccountControlOptions
	writes serviceWrites
}

// NewAccountControl returns the use case, or an error naming a missing dependency.
func NewAccountControl(d AccountControlDeps, o AccountControlOptions) (*AccountControl, error) {
	var missing []string
	for _, m := range []struct {
		name string
		nil  bool
	}{
		{"Idempotency", d.Idempotency == nil}, {"Accounts", d.Accounts == nil}, {"Flows", d.Flows == nil},
		{"Sessions", d.Sessions == nil}, {"Outbox", d.Outbox == nil}, {"Notices", d.Notices == nil},
		{"Records", d.Records == nil}, {"Audit", d.Audit == nil}, {"Clock", d.Clock == nil}, {"Logger", d.Logger == nil},
	} {
		if m.nil {
			missing = append(missing, m.name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("account control: missing %s", strings.Join(missing, ", "))
	}
	o.ReasonCodes, o.Roles = slices.Clone(o.ReasonCodes), slices.Clone(o.Roles)
	return &AccountControl{d: d, o: o,
		writes: serviceWrites{idem: d.Idempotency, audit: d.Audit, logger: d.Logger}}, nil
}

// SetStatus is PUT /v1/accounts/{accountId}/status.
type SetStatus struct {
	AccountID uuid.UUID
	Change    account.Change
	// RevokeSessions also revokes every session at once.
	RevokeSessions bool
}

// SetStatus changes the account's status as account.Transition decides (SDD §8.1) and renders its
// record. A change emits account.status_changed; a no-op does not. The sessions are left alone
// unless the command asks (SDD D-5): the next request of a suspended or banned account is
// restricted anyway. Asked, they are revoked on a no-op too. A deleted target is refused: closing
// an account is an operation of its own.
func (c *AccountControl) SetStatus(ctx context.Context, w ServiceWrite, cmd SetStatus, render RenderRecord) (IdempotentResponse, error) {
	var rec DirectoryRecord
	return c.writes.run(ctx, w, auditSetStatus, cmd.AccountID, func(ctx context.Context) error {
		if cmd.Change.To == account.StatusDeleted {
			return invalidField("status", domain.FieldNotAllowed)
		}
		a, err := c.d.Accounts.GetForUpdate(ctx, cmd.AccountID)
		if err != nil {
			return err
		}
		d, err := account.Transition(a.Status, cmd.Change, c.o.ReasonCodes, c.d.Clock.Now())
		if err != nil {
			return err
		}
		if err := c.d.Accounts.ApplyStatus(ctx, a.ID, d); err != nil {
			return err
		}
		if d.Changed {
			if err := c.d.Outbox.Event(ctx, EventStatusChanged, a.ID, StatusChanged{AccountID: a.ID, Status: d.Status,
				PreviousStatus: a.Status, ReasonCode: d.Reason, Until: d.Until, SessionsRevoked: cmd.RevokeSessions,
				Actor: ServiceActor(w.Caller)}); err != nil {
				return err
			}
		}
		revoked := 0
		if cmd.RevokeSessions {
			if revoked, err = c.revokeAll(ctx, w, a.ID, session.RevokeStatusChange); err != nil {
				return err
			}
		}
		details := map[string]any{"from": string(a.Status), "to": string(d.Status), "changed": d.Changed,
			"revoke_sessions": cmd.RevokeSessions, "sessions_revoked": revoked}
		if d.Reason != "" {
			details["reason_code"] = d.Reason
		}
		if d.Until != nil {
			details["until"] = *d.Until
		}
		if err := c.d.Audit.Write(ctx, w.entry(auditSetStatus, a.ID, details)); err != nil {
			return err
		}
		rec, err = c.record(ctx, a.ID)
		return err
	}, func(err error) (IdempotentResponse, error) { return render(rec, err) })
}

// SetRoles is PUT /v1/accounts/{accountId}/roles: Roles is the whole set. An empty one removes every
// role; nil is refused. A repeated role counts once.
type SetRoles struct {
	AccountID uuid.UUID
	Roles     []string
}

// SetRoles replaces the account's role set (SDD D-6) and renders its record. Every role must be in
// the catalogue (ROLE_UNKNOWN). A pending or deleted account is STATUS_TRANSITION_INVALID:
// completing a registration or invitation sets the roles, so a change before it would be lost. A
// change emits account.roles_changed; removing a role also revokes every session, when configured.
// The set the account has already is a no-op.
func (c *AccountControl) SetRoles(ctx context.Context, w ServiceWrite, cmd SetRoles, render RenderRecord) (IdempotentResponse, error) {
	var rec DirectoryRecord
	return c.writes.run(ctx, w, auditSetRoles, cmd.AccountID, func(ctx context.Context) error {
		if cmd.Roles == nil {
			return invalidField("roles", domain.FieldRequired)
		}
		a, err := c.d.Accounts.GetForUpdate(ctx, cmd.AccountID)
		if err != nil {
			return err
		}
		if len(without(cmd.Roles, c.o.Roles)) > 0 {
			return &domain.Error{Code: domain.CodeRoleUnknown, Detail: "a role is not in the catalogue"}
		}
		if a.Status == account.StatusPending || a.Status == account.StatusDeleted {
			return &domain.Error{Code: domain.CodeStatusTransitionInvalid,
				Detail: "the roles of a " + string(a.Status) + " account cannot change"}
		}
		held, err := c.d.Accounts.Roles(ctx, a.ID)
		if err != nil {
			return err
		}
		previous := make([]string, len(held))
		for i, r := range held {
			previous[i] = r.Name
		}
		slices.Sort(previous)
		roles := without(cmd.Roles, nil)
		added, removed := without(roles, previous), without(previous, roles)
		changed, revoked := len(added)+len(removed) > 0, 0
		if changed {
			if err := c.d.Accounts.SetRoles(ctx, a.ID, roles, "service:"+w.Caller.ID); err != nil {
				return err
			}
			if err := c.d.Outbox.Event(ctx, EventRolesChanged, a.ID, RolesChanged{AccountID: a.ID, Roles: roles,
				PreviousRoles: previous, Added: added, Removed: removed, Actor: ServiceActor(w.Caller)}); err != nil {
				return err
			}
		}
		if len(removed) > 0 && c.o.RevokeOnRoleRemoval {
			if revoked, err = c.revokeAll(ctx, w, a.ID, session.RevokeRolesRemoved); err != nil {
				return err
			}
		}
		if err := c.d.Audit.Write(ctx, w.entry(auditSetRoles, a.ID, map[string]any{
			"added": added, "removed": removed, "changed": changed, "sessions_revoked": revoked})); err != nil {
			return err
		}
		rec, err = c.record(ctx, a.ID)
		return err
	}, func(err error) (IdempotentResponse, error) { return render(rec, err) })
}

// without returns the roles of set that are not in other, sorted and without repeats, in a new slice
// that is never nil.
func without(set, other []string) []string {
	out := []string{}
	for _, r := range set {
		if !slices.Contains(other, r) {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// RevokeSessions revokes every session of the account (POST /v1/accounts/{accountId}/sessions/revoke)
// and, when any was live, emits account.sessions_revoked and sends the notice. An account with none,
// whatever its status, answers the same.
func (c *AccountControl) RevokeSessions(ctx context.Context, w ServiceWrite, accountID uuid.UUID, render RenderEmpty) (IdempotentResponse, error) {
	return c.writes.run(ctx, w, auditRevokeSessions, accountID, func(ctx context.Context) error {
		a, err := c.d.Accounts.GetForUpdate(ctx, accountID)
		if err != nil {
			return err
		}
		revoked, err := c.revokeAll(ctx, w, a.ID, session.RevokeServiceRevoked)
		if err != nil {
			return err
		}
		details := map[string]any{"sessions_revoked": revoked}
		if revoked > 0 {
			skip, err := c.d.Notices.Send(ctx, a, Notice{Purpose: message.NoticeSessionsRevoked, Variables: map[string]any{
				"reason": string(session.RevokeServiceRevoked), "occurred_at": c.d.Clock.Now().Format(time.RFC3339)}})
			if err != nil {
				return err
			}
			if skip != "" {
				details["notice_skipped"] = string(skip)
			}
		}
		return c.d.Audit.Write(ctx, w.entry(auditRevokeSessions, a.ID, details))
	}, render)
}

// revokeAll revokes every live session of the locked account for reason and returns how many; it
// emits account.sessions_revoked when there were any.
func (c *AccountControl) revokeAll(ctx context.Context, w ServiceWrite, id uuid.UUID, reason session.RevokeReason) (int, error) {
	n, err := c.d.Sessions.RevokeAll(ctx, id, reason)
	if err != nil || n == 0 {
		return 0, err
	}
	return n, c.d.Outbox.Event(ctx, EventSessionsRevoked, id,
		SessionsRevoked{AccountID: id, Reason: reason, Count: n, Actor: ServiceActor(w.Caller)})
}

// record is lockedRecord on the use case's store.
func (c *AccountControl) record(ctx context.Context, id uuid.UUID) (DirectoryRecord, error) {
	return lockedRecord(ctx, c.d.Records, id)
}

// lockedRecord reads the locked account's directory record, without identifiers, as the
// transaction will leave it: call it after the last write and event.
func lockedRecord(ctx context.Context, store DirectoryStore, id uuid.UUID) (DirectoryRecord, error) {
	recs, err := store.Records(ctx, []uuid.UUID{id}, DirectoryQuery{IncludeDeleted: true})
	if err != nil {
		return DirectoryRecord{}, err
	}
	if len(recs) != 1 {
		return DirectoryRecord{}, errors.New("account control: the locked account has no directory record")
	}
	return recs[0], nil
}

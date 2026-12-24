package app

import (
	"context"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// auditClose is the audit action of closing an account.
const auditClose = "account.close"

// Close closes the account (DELETE /v1/accounts/{accountId}, TDD-02 §9, SDD D-5), a pending one
// too: its credentials are erased, its identifiers released, its open flows of every kind cancelled
// (account_closed) and its sessions revoked (account_deleted), and account.deleted is emitted. That
// event implies the revocation, so account.sessions_revoked is not. Nobody is written to: the
// product decides how to tell the person. A closed account is a success that changes and emits
// nothing.
//
// Accounts.ApplyStatus leaves the flows and the sessions to its caller, in that order (G-5). Every
// step of a sign-in, a reset or a link confirmation locks the account and decides again under the
// lock, and a refresh locks its session, so whatever races a close ends before it and is revoked,
// or finds the account closed.
func (c *AccountControl) Close(ctx context.Context, w ServiceWrite, accountID uuid.UUID, render RenderEmpty) (IdempotentResponse, error) {
	return c.writes.run(ctx, w, auditClose, accountID, func(ctx context.Context) error {
		a, err := c.d.Accounts.GetForUpdate(ctx, accountID)
		if err != nil {
			return err
		}
		d, err := account.Transition(a.Status, account.Change{To: account.StatusDeleted}, nil, c.d.Clock.Now())
		if err != nil {
			return err
		}
		details := map[string]any{"from": string(a.Status), "changed": d.Changed}
		if d.Changed {
			if err := c.d.Accounts.ApplyStatus(ctx, a.ID, d); err != nil {
				return err
			}
			cancelled := 0
			for _, kind := range flow.Kinds() { // every kind, so one added later is closed too
				n, err := c.d.Flows.CancelOpen(ctx, a.ID, kind, flow.CloseAccountClosed)
				if err != nil {
					return err
				}
				cancelled += n
			}
			revoked, err := c.d.Sessions.RevokeAll(ctx, a.ID, session.RevokeAccountDeleted)
			if err != nil {
				return err
			}
			details["flows_cancelled"], details["sessions_revoked"] = cancelled, revoked
			if err := c.d.Outbox.Event(ctx, EventDeleted, a.ID, AccountDeleted{AccountID: a.ID, Actor: ServiceActor(w.Caller)}); err != nil {
				return err
			}
		}
		return c.d.Audit.Write(ctx, w.entry(auditClose, a.ID, details))
	}, render)
}

package ops

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// ActionSessionsRevokeAll is the audit action of revoking sessions: one entry per account, in the
// transaction that revoked its sessions, and one for the run when it was for every account.
const ActionSessionsRevokeAll = "sessions.revoke_all"

// SessionBatch is how many accounts RevokeAll takes in one transaction, whose locks a request
// about one of them waits for.
const SessionBatch = 100

// Revoked counts what a run revoked: Sessions live sessions, of Accounts accounts.
type Revoked struct {
	Accounts, Sessions int
}

// Sessions holds the operator commands on sessions (TDD-04 §2).
type Sessions struct {
	store  app.OperatorSessions
	uow    app.UnitOfWork
	outbox app.OutboxWriter
	audit  app.AuditWriter
	batch  int
}

// NewSessions returns the commands, which take batch accounts in one transaction. It refuses a
// missing dependency.
func NewSessions(store app.OperatorSessions, uow app.UnitOfWork, outbox app.OutboxWriter, audit app.AuditWriter, batch int) (*Sessions, error) {
	if store == nil || uow == nil || outbox == nil || audit == nil || batch < 1 {
		return nil, errors.New("session commands: a store, a unit of work, an outbox, an audit writer and a batch above 0 are required")
	}
	return &Sessions{store: store, uow: uow, outbox: outbox, audit: audit, batch: batch}, nil
}

// RevokeAll revokes every session that was live when it started, a batch of accounts at a time,
// each with its account's event and audit entry. An interrupted run leaves the batches it
// committed, which are what it returns beside the error; the next run does the rest.
func (s *Sessions) RevokeAll(ctx context.Context, actor string) (Revoked, error) {
	if err := CheckActor(actor); err != nil {
		return Revoked{}, err
	}
	r := run{audit: s.audit, actor: actor, action: ActionSessionsRevokeAll}
	total, err := s.revokeAll(ctx, actor)
	details := map[string]any{"accounts": total.Accounts, "sessions": total.Sessions}
	if err != nil {
		return total, r.failed(ctx, details, err)
	}
	return total, r.succeeded(ctx, details)
}

// revokeAll goes over the accounts until a pass finds none: a sign-in whose transaction began
// before the run may commit behind it.
func (s *Sessions) revokeAll(ctx context.Context, actor string) (Revoked, error) {
	var total Revoked
	before, err := s.store.Now(ctx)
	if err != nil {
		return total, err
	}
	for {
		found := false
		for after := uuid.Nil; ; {
			var revoked []app.RevokedSessions
			var last uuid.UUID
			err := s.uow.Do(ctx, func(ctx context.Context) error {
				var err error
				if revoked, last, err = s.store.RevokeBatch(ctx, before, after, s.batch); err != nil {
					return err
				}
				for _, a := range revoked {
					if err := s.record(ctx, actor, a); err != nil {
						return err
					}
				}
				return nil
			})
			if err != nil {
				return total, err
			}
			for _, a := range revoked {
				total.Accounts++
				total.Sessions += a.Count
			}
			if last == uuid.Nil {
				break
			}
			after, found = last, true
		}
		if !found {
			return total, nil
		}
	}
}

// RevokeAccount revokes every live session of the account and returns how many. An unknown
// account is app.ErrAccountUnknown.
func (s *Sessions) RevokeAccount(ctx context.Context, actor string, id uuid.UUID) (int, error) {
	if err := CheckActor(actor); err != nil {
		return 0, err
	}
	var n int
	err := s.uow.Do(ctx, func(ctx context.Context) error {
		var err error
		if n, err = s.store.RevokeAccount(ctx, id); err != nil {
			return err
		}
		return s.record(ctx, actor, app.RevokedSessions{AccountID: id, Count: n})
	})
	if err != nil {
		return 0, run{audit: s.audit, actor: actor, action: ActionSessionsRevokeAll, account: id}.failed(ctx, nil, err)
	}
	return n, nil
}

// record writes the event of an account's revoked sessions, if there were any, and the audit
// entry, in the transaction that revoked them.
func (s *Sessions) record(ctx context.Context, actor string, a app.RevokedSessions) error {
	if a.Count > 0 {
		if err := s.outbox.Event(ctx, app.EventSessionsRevoked, a.AccountID, app.SessionsRevoked{
			AccountID: a.AccountID, Reason: session.RevokeOperator, Count: a.Count, Actor: app.OperatorActor(actor),
		}); err != nil {
			return err
		}
	}
	return run{audit: s.audit, actor: actor, action: ActionSessionsRevokeAll, account: a.AccountID}.
		succeeded(ctx, map[string]any{"sessions": a.Count})
}

package ops

import (
	"context"
	"errors"
	"time"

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

// SettleWait is how long RevokeAll waits for the transactions that began before it.
const SettleWait = 10 * time.Second

// settlePoll is how long it waits between two looks at them.
const settlePoll = 50 * time.Millisecond

// ErrOpenTransaction is returned by RevokeAll when a transaction that began before the run stayed open:
// every session that could be seen is revoked, but a sign-in in it may add one.
var ErrOpenTransaction = errors.New("a transaction that began before the run is still open and may hold a sign-in")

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
	settle time.Duration
}

// NewSessions returns the commands, which take batch accounts in one transaction and wait up to
// settle for the transactions that began before the run. It refuses a missing dependency.
func NewSessions(store app.OperatorSessions, uow app.UnitOfWork, outbox app.OutboxWriter, audit app.AuditWriter, batch int, settle time.Duration) (*Sessions, error) {
	if store == nil || uow == nil || outbox == nil || audit == nil || batch < 1 || settle < 0 {
		return nil, errors.New("session commands: a store, a unit of work, an outbox, an audit writer, a batch above 0 and a wait not below 0 are required")
	}
	return &Sessions{store: store, uow: uow, outbox: outbox, audit: audit, batch: batch, settle: settle}, nil
}

// RevokeAll revokes every session that was live when it started, a batch of accounts at a time,
// each with its account's event and audit entry. An interrupted run leaves the batches it
// committed, which are what it returns beside the error. The next run does the rest, and has a cut-off of
// its own: it also revokes the sessions created since.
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
	return total, r.finished(ctx, details)
}

// revokeAll goes over the accounts until a pass finds none that began when no transaction from
// before the run was open: a sign-in in one may commit behind a pass, with a session that counts.
func (s *Sessions) revokeAll(ctx context.Context, actor string) (Revoked, error) {
	var total Revoked
	before, err := s.store.Now(ctx)
	if err != nil {
		return total, err
	}
	for start := time.Now(); ; {
		open, err := s.store.OpenSince(ctx, before)
		if err != nil {
			return total, err
		}
		found, err := s.pass(ctx, actor, before, &total)
		if err != nil {
			return total, err
		}
		switch {
		case found:
			continue
		case !open:
			return total, nil
		case time.Since(start) >= s.settle:
			return total, ErrOpenTransaction
		}
		select {
		case <-ctx.Done():
			return total, ctx.Err()
		case <-time.After(settlePoll):
		}
	}
}

// pass goes once over the accounts with a live session created up to before, and reports whether
// there were any.
func (s *Sessions) pass(ctx context.Context, actor string, before time.Time, total *Revoked) (found bool, err error) {
	for after := uuid.Nil; ; {
		var revoked []app.RevokedSessions
		var last uuid.UUID
		if err := s.uow.Do(ctx, func(ctx context.Context) error {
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
		}); err != nil {
			return found, err
		}
		for _, a := range revoked {
			total.Accounts++
			total.Sessions += a.Count
		}
		if last == uuid.Nil {
			return found, nil
		}
		after, found = last, true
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

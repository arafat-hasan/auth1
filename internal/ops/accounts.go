package ops

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
)

// ActionAccountsErase is the audit action of an erasure.
const ActionAccountsErase = "accounts.erase"

// Accounts holds the operator command on accounts (TDD-01 §5.1).
type Accounts struct {
	store app.OperatorAccounts
	uow   app.UnitOfWork
	audit app.AuditWriter
}

// NewAccounts returns the command. It refuses a missing dependency.
func NewAccounts(store app.OperatorAccounts, uow app.UnitOfWork, audit app.AuditWriter) (*Accounts, error) {
	if store == nil || uow == nil || audit == nil {
		return nil, errors.New("account commands: a store, a unit of work and an audit writer are required")
	}
	return &Accounts{store: store, uow: uow, audit: audit}, nil
}

// Erase erases the personal data of a deleted account, which cannot be undone, with its audit entry
// in the same transaction. An account that is not deleted is app.ErrAccountNotDeleted, an unknown one
// app.ErrAccountUnknown.
func (a *Accounts) Erase(ctx context.Context, actor string, id uuid.UUID) (app.ErasedAccount, error) {
	if err := CheckActor(actor); err != nil {
		return app.ErasedAccount{}, err
	}
	r := run{audit: a.audit, actor: actor, action: ActionAccountsErase, account: id}
	var n app.ErasedAccount
	err := a.uow.Do(ctx, func(ctx context.Context) error {
		var err error
		if n, err = a.store.Erase(ctx, id); err != nil {
			return err
		}
		return r.succeeded(ctx, map[string]any{"identifiers": n.Identifiers, "flows": n.Flows, "challenges": n.Challenges,
			"sessions": n.Sessions, "throttles": n.Throttles, "credentials": n.Credentials, "messages": n.Messages, "unsent": n.Unsent, "audit_rows": n.AuditRows})
	})
	if err != nil {
		return app.ErasedAccount{}, r.failed(ctx, nil, err)
	}
	return n, nil
}

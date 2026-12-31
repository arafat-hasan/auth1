package ops

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
)

// The audit actions of the outbox commands.
const (
	ActionOutboxList  = "outbox.list"
	ActionOutboxRetry = "outbox.retry"
	ActionOutboxSkip  = "outbox.skip"
)

// Outbox holds the operator commands on parked outbox rows (TDD-06 §3.1, TDD-08 §1). Every
// command is audited as the operator who ran it (SDD §6); a change is audited in its own
// transaction, a refusal or a failure after it. No audit entry or output holds a row's body (G-6).
type Outbox struct {
	store app.ParkedOutbox
	uow   app.UnitOfWork
	audit app.AuditWriter
}

// NewOutbox returns the outbox commands. It refuses a missing dependency.
func NewOutbox(store app.ParkedOutbox, uow app.UnitOfWork, audit app.AuditWriter) (*Outbox, error) {
	if store == nil || uow == nil || audit == nil {
		return nil, errors.New("outbox commands: a store, a unit of work and an audit writer are required")
	}
	return &Outbox{store: store, uow: uow, audit: audit}, nil
}

// List returns up to limit parked rows, oldest first, and audits outbox.list with their count.
func (o *Outbox) List(ctx context.Context, actor string, limit int) ([]app.ParkedRow, error) {
	if err := CheckActor(actor); err != nil {
		return nil, err
	}
	r := run{audit: o.audit, actor: actor, action: ActionOutboxList}
	rows, err := o.store.ListParked(ctx, limit)
	if err != nil {
		return nil, r.failed(ctx, nil, err)
	}
	if err := r.finished(ctx, map[string]any{"count": len(rows)}); err != nil {
		return nil, err
	}
	return rows, nil
}

// Retry makes a parked row due again with its attempts reset, and returns it as it was. A row
// that is not parked is app.ErrNotParked, audited as a failure.
func (o *Outbox) Retry(ctx context.Context, actor string, id uuid.UUID) (app.ParkedRow, error) {
	return o.change(ctx, actor, id, ActionOutboxRetry, o.store.Retry)
}

// Skip marks a parked row published, unsent, and returns it as it was. A row that is not parked
// is app.ErrNotParked, audited as a failure.
func (o *Outbox) Skip(ctx context.Context, actor string, id uuid.UUID) (app.ParkedRow, error) {
	return o.change(ctx, actor, id, ActionOutboxSkip, o.store.Skip)
}

// change runs apply and its audit entry in one transaction.
func (o *Outbox) change(ctx context.Context, actor string, id uuid.UUID, action string,
	apply func(context.Context, uuid.UUID) (app.ParkedRow, error),
) (app.ParkedRow, error) {
	if err := CheckActor(actor); err != nil {
		return app.ParkedRow{}, err
	}
	var row app.ParkedRow
	err := o.uow.Do(ctx, func(ctx context.Context) error {
		var err error
		if row, err = apply(ctx, id); err != nil {
			return err
		}
		return run{audit: o.audit, actor: actor, action: action, account: row.Subject}.
			succeeded(ctx, map[string]any{"row": row.ID.String(), "destination": row.Destination, "type": row.Type})
	})
	if err != nil {
		return app.ParkedRow{}, run{audit: o.audit, actor: actor, action: action}.failed(ctx, map[string]any{"row": id.String()}, err)
	}
	return row, nil
}

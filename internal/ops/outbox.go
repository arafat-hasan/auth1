package ops

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
)

// ErrActor is returned for a missing or malformed operator name: 1 to 128 printable ASCII
// characters, as an Auth1-Actor header.
var ErrActor = errors.New("the operator's name must be 1 to 128 printable ASCII characters")

// The audit actions of the outbox commands.
const (
	ActionOutboxList  = "outbox.list"
	ActionOutboxRetry = "outbox.retry"
	ActionOutboxSkip  = "outbox.skip"
)

// Outbox holds the operator commands on parked outbox rows (TDD-06 §3.1, TDD-08 §1). Every
// command is audited as the operator who ran it (SDD §6); a change is audited in its own
// transaction, a refusal after it. No audit entry or output holds a row's body (G-6).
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

// CheckActor returns ErrActor for an operator name that is empty, longer than 128 bytes or not
// printable ASCII. The commands check it themselves; a CLI checks it before opening anything.
func CheckActor(actor string) error {
	if actor == "" || len(actor) > 128 {
		return ErrActor
	}
	for i := range len(actor) {
		if actor[i] < 0x20 || actor[i] > 0x7e {
			return ErrActor
		}
	}
	return nil
}

// List returns up to limit parked rows, oldest first, and audits outbox.list with their count.
func (o *Outbox) List(ctx context.Context, actor string, limit int) ([]app.ParkedRow, error) {
	if err := CheckActor(actor); err != nil {
		return nil, err
	}
	rows, err := o.store.ListParked(ctx, limit)
	if err != nil {
		return nil, err
	}
	if err := o.audit.Write(ctx, app.AuditEntry{
		ActorKind: app.ActorOperator, ActorID: actor, Action: ActionOutboxList, Outcome: app.OutcomeSuccess,
		Details: map[string]any{"count": len(rows)},
	}); err != nil {
		return nil, fmt.Errorf("audit: %w", err)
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
		return o.audit.Write(ctx, app.AuditEntry{
			AccountID: row.Subject, ActorKind: app.ActorOperator, ActorID: actor, Action: action,
			Outcome: app.OutcomeSuccess,
			Details: map[string]any{"row": row.ID.String(), "destination": row.Destination, "type": row.Type},
		})
	})
	if errors.Is(err, app.ErrNotParked) {
		if aerr := o.audit.Write(ctx, app.AuditEntry{
			ActorKind: app.ActorOperator, ActorID: actor, Action: action, Outcome: app.OutcomeFailure,
			Details: map[string]any{"row": id.String(), "reason": "not parked"},
		}); aerr != nil {
			return app.ParkedRow{}, errors.Join(err, fmt.Errorf("audit: %w", aerr))
		}
	}
	if err != nil {
		return app.ParkedRow{}, err
	}
	return row, nil
}

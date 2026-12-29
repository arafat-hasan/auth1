package ops

import (
	"context"
	"errors"

	"github.com/arafat-hasan/auth1/internal/app"
)

// ActionRebuildIndexes is the audit action of a blind-index rebuild.
const ActionRebuildIndexes = "crypto.rebuild_bidx"

// Indexes holds the operator command on the blind indexes (TDD-01 §3.2).
type Indexes struct {
	store app.OperatorIndexes
	uow   app.UnitOfWork
	audit app.AuditWriter
}

// NewIndexes returns the command. It refuses a missing dependency.
func NewIndexes(store app.OperatorIndexes, uow app.UnitOfWork, audit app.AuditWriter) (*Indexes, error) {
	if store == nil || uow == nil || audit == nil {
		return nil, errors.New("blind-index commands: a store, a unit of work and an audit writer are required")
	}
	return &Indexes{store: store, uow: uow, audit: audit}, nil
}

// Rebuild recomputes every blind index under the configured key while the service is stopped
// (else app.ErrServiceRunning). It is one transaction, with its audit entry: an index under the old
// key beside one under the new would let two accounts verify one address, so an interrupted run
// changes nothing.
func (x *Indexes) Rebuild(ctx context.Context, actor string) (app.RebuiltIndexes, error) {
	if err := CheckActor(actor); err != nil {
		return app.RebuiltIndexes{}, err
	}
	r := run{audit: x.audit, actor: actor, action: ActionRebuildIndexes}
	var n app.RebuiltIndexes
	err := x.uow.Do(ctx, func(ctx context.Context) error {
		if err := x.store.Exclude(ctx); err != nil {
			return err
		}
		var err error
		if n, err = x.store.Rebuild(ctx); err != nil {
			return err
		}
		return r.succeeded(ctx, map[string]any{"identifiers": n.Identifiers, "challenges": n.Challenges, "sends": n.Sends,
			"bootstrap_keys": n.BootstrapKeys})
	})
	if err != nil {
		return app.RebuiltIndexes{}, r.failed(ctx, nil, err)
	}
	return n, nil
}

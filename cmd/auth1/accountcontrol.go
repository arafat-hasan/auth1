package main

import (
	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
)

// newIdempotency builds the Idempotency-Key runs of the service writes (TDD-05 §4), whose keys are
// kept for retention.idempotency_keys.
func newIdempotency(p registrationParts) (*app.Idempotency, error) {
	uow := postgres.NewUnitOfWork(p.db, p.cfg.Database.AcquireTimeout, p.tracing)
	keys := postgres.NewIdempotencyKeys(p.db, crypto.NewFieldCrypto(p.keys.fields))
	return app.NewIdempotency(uow, uow, keys, p.cfg.Retention.IdempotencyKeys)
}

// newAccountControl builds account control (TDD-05 §6) on PostgreSQL.
func newAccountControl(p registrationParts) (*app.AccountControl, error) {
	cfg := p.cfg
	fc := crypto.NewFieldCrypto(p.keys.fields)
	bidx, err := crypto.NewBlindIndex(p.keys.blindIndex)
	if err != nil {
		return nil, err
	}
	idem, err := newIdempotency(p)
	if err != nil {
		return nil, err
	}
	clock := system.Clock{}
	accounts, outbox := postgres.NewAccounts(p.db, fc, bidx), postgres.NewOutbox(p.db, system.UUIDv7{})
	return app.NewAccountControl(app.AccountControlDeps{
		Idempotency: idem, Accounts: accounts, Flows: postgres.NewFlows(p.db, fc, bidx),
		Sessions: postgres.NewSessions(p.db, fc), Outbox: outbox,
		Notices: app.NewNotices(accounts, outbox, app.NewMessages(p.types), p.registry, clock, newSMSBudget(p),
			app.NoticeOptions{RetiredAddressWindow: cfg.Delivery.RetiredAddressWindow, NewSignIn: cfg.Delivery.Notices.NewSignIn}),
		Records: postgres.NewDirectory(p.db, fc, bidx), Audit: postgres.NewAudit(p.db), Clock: clock, Logger: p.logger,
	}, app.AccountControlOptions{
		ReasonCodes: cfg.Statuses.ReasonCodes, Roles: cfg.Roles.Catalog,
		RevokeOnRoleRemoval: cfg.Roles.RevokeSessionsOnRemoval,
	})
}

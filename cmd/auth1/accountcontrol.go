package main

import (
	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
)

// newAccountControl builds account control (TDD-05 §6) on PostgreSQL: each write runs once per
// Idempotency-Key, kept for retention.idempotency_keys.
func newAccountControl(p registrationParts) (*app.AccountControl, error) {
	cfg := p.cfg
	fc := crypto.NewFieldCrypto(p.keys.fields)
	bidx, err := crypto.NewBlindIndex(p.keys.blindIndex)
	if err != nil {
		return nil, err
	}
	uow := postgres.NewUnitOfWork(p.db, cfg.Database.AcquireTimeout, p.tracing)
	idem, err := app.NewIdempotency(uow, uow, postgres.NewIdempotencyKeys(p.db, fc), cfg.Retention.IdempotencyKeys)
	if err != nil {
		return nil, err
	}
	clock := system.Clock{}
	accounts, outbox := postgres.NewAccounts(p.db, fc, bidx), postgres.NewOutbox(p.db, system.UUIDv7{})
	return app.NewAccountControl(app.AccountControlDeps{
		Idempotency: idem, Accounts: accounts, Flows: postgres.NewFlows(p.db, fc, bidx),
		Sessions: postgres.NewSessions(p.db, fc), Outbox: outbox,
		Notices: app.NewNotices(accounts, outbox, app.NewMessages(p.types), p.registry, clock,
			app.NoticeOptions{RetiredAddressWindow: cfg.Delivery.RetiredAddressWindow, NewSignIn: cfg.Delivery.Notices.NewSignIn}),
		Records: postgres.NewDirectory(p.db, fc, bidx), Audit: postgres.NewAudit(p.db), Clock: clock, Logger: p.logger,
	}, app.AccountControlOptions{
		ReasonCodes: cfg.Statuses.ReasonCodes, Roles: cfg.Roles.Catalog,
		RevokeOnRoleRemoval: cfg.Roles.RevokeSessionsOnRemoval,
	})
}

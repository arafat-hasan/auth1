package main

import (
	"crypto/rand"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
)

// newEnrolment builds forced TOTP enrolment (TDD-03 §4.1) on PostgreSQL, from the parts
// registration is built from and the sign-in it completes, with mfa.totp.issuer, mfa.totp.label
// and mfa.recovery_codes.
func newEnrolment(p registrationParts, signIn *app.SignIn) (*app.Enrolment, error) {
	cfg := p.cfg
	fc := crypto.NewFieldCrypto(p.keys.fields)
	bidx, err := crypto.NewBlindIndex(p.keys.blindIndex)
	if err != nil {
		return nil, err
	}
	mac, err := crypto.NewMAC(p.keys.mac)
	if err != nil {
		return nil, err
	}
	ids, clock := system.UUIDv7{}, system.Clock{}
	accounts, flows := postgres.NewAccounts(p.db, fc, bidx), postgres.NewFlows(p.db, fc, bidx, p.outcomes)
	outbox := postgres.NewOutbox(p.db, ids)
	notices, err := newNotices(p, accounts, outbox)
	if err != nil {
		return nil, err
	}
	uow := postgres.NewUnitOfWork(p.db, cfg.Database.AcquireTimeout, p.tracing)
	factors, err := newSecondFactor(cfg, p.keys.mac, app.SecondFactorDeps{
		UnitOfWork: uow, Accounts: accounts, Flows: flows, Notices: notices, Metrics: p.outcomes, Clock: clock,
	})
	if err != nil {
		return nil, err
	}
	return app.NewEnrolment(app.EnrolmentDeps{
		UnitOfWork: uow, Accounts: accounts, Flows: flows, Factors: factors, SignIn: signIn, Outbox: outbox,
		Notices: notices, MAC: mac, Audit: postgres.NewAudit(p.db), Limits: p.limits, IDs: ids, Clock: clock,
		Rand: rand.Reader, Logger: p.logger,
	}, totpOptions(cfg))
}

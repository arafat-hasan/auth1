package main

import (
	"crypto/rand"

	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// newIdentifierChange builds the email and phone changes (TDD-02 §7).
func newIdentifierChange(p registrationParts, c *credentialPorts, reauth *app.Reauthentication) (*app.IdentifierChange, error) {
	ids, clock := system.UUIDv7{}, system.Clock{}
	challenges, err := app.NewChallenges(c.flows, c.outbox, app.NewMessages(p.types), c.mac, ids, clock, c.sms, p.outcomes, rand.Reader, challengeRules(p.cfg, p.cfg.Links.VerificationTTL))
	if err != nil {
		return nil, err
	}
	links := make(map[string]bool, len(p.cfg.Clients))
	for _, cl := range p.cfg.Clients {
		links[cl.ID] = cl.LinkBaseURL != "" // as the resolver, which omits a link without one
	}
	return app.NewIdentifierChange(app.IdentifierChangeDeps{
		Reauth: reauth, UnitOfWork: c.uow, Savepoints: c.uow, Accounts: c.accounts, Flows: c.flows, Challenges: challenges,
		Factors: c.factors, Notices: c.notices, Outbox: c.outbox, Audit: c.audit, Registry: p.registry, Limits: p.limits,
		MAC: c.mac, IDs: ids, Clock: clock, Rand: rand.Reader, Logger: p.logger,
	}, app.IdentifierChangeOptions{
		ConfirmOld:   flow.ConfirmOld(p.cfg.IdentifierChanges.ConfirmOldEmail),
		PhoneFlowTTL: p.cfg.Flows.PhoneChangeTTL, LinkClients: links,
	})
}

// newSupportChange builds the email changes support starts (TDD-02 §7.2), over c.
func newSupportChange(p registrationParts, c *app.IdentifierChange) (*app.SupportChange, error) {
	idem, err := newIdempotency(p)
	if err != nil {
		return nil, err
	}
	return app.NewSupportChange(c, idem)
}

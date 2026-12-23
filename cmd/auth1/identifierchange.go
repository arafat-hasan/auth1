package main

import (
	"crypto/rand"

	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// verificationRules are the rules of the challenges that verify an address: those of registration,
// resume and the identifier changes, whose links live links.verification_ttl.
func verificationRules(cfg *config.Config) app.ChallengeRules {
	return app.ChallengeRules{
		OTPLength: cfg.OTP.Length, MaxAttempts: cfg.OTP.MaxAttempts, OTPTTL: cfg.OTP.TTL, LinkTTL: cfg.Links.VerificationTTL,
		Windows:  app.SendWindows{Short: cfg.OTP.ResendAfter, Long: sendWindowLong},
		MaxShort: sendsPerShortWindow, MaxLong: cfg.OTP.MaxSendsPerHour, Cooldown: cfg.OTP.Cooldown,
	}
}

// newIdentifierChange builds the email and phone changes (TDD-02 §7).
func newIdentifierChange(p registrationParts, c *credentialPorts, reauth *app.Reauthentication) (*app.IdentifierChange, error) {
	ids, clock := system.UUIDv7{}, system.Clock{}
	challenges, err := app.NewChallenges(c.flows, c.outbox, app.NewMessages(p.types), c.mac, ids, clock, rand.Reader, verificationRules(p.cfg))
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

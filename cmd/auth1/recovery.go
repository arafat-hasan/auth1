package main

import (
	"crypto/rand"
	"fmt"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// loadRecovery checks recovery.via against the registry (for config check and serve): it must be
// a configured identifier type of the email channel, since the reset link goes only by email.
func loadRecovery(cfg *config.Config, registry *identifier.Registry) []*config.Problem {
	t, ok := registry.Type(cfg.Recovery.Via)
	switch {
	case !ok:
		return []*config.Problem{{Path: "recovery.via", Message: fmt.Sprintf("%q is not a configured identifier type", cfg.Recovery.Via)}}
	case t.Channel() != message.Email:
		return []*config.Problem{{Path: "recovery.via", Message: fmt.Sprintf("%q is not an email type: reset links go only by email", cfg.Recovery.Via)}}
	}
	return nil
}

// newRecovery builds the password reset (TDD-02 §6) on PostgreSQL, from the parts registration
// is built from. Its link lives links.reset_ttl, and so does its flow.
func newRecovery(p registrationParts) (*app.Recovery, error) {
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
	accounts, flows := postgres.NewAccounts(p.db, fc, bidx), postgres.NewFlows(p.db, fc, bidx)
	outbox := postgres.NewOutbox(p.db, ids)
	messages := app.NewMessages(p.types)
	challenges, err := app.NewChallenges(flows, outbox, messages, mac, ids, clock, rand.Reader, app.ChallengeRules{
		OTPLength: cfg.OTP.Length, MaxAttempts: cfg.OTP.MaxAttempts, OTPTTL: cfg.OTP.TTL, LinkTTL: cfg.Links.ResetTTL,
		Windows:  app.SendWindows{Short: cfg.OTP.ResendAfter, Long: sendWindowLong},
		MaxShort: sendsPerShortWindow, MaxLong: cfg.OTP.MaxSendsPerHour, Cooldown: cfg.OTP.Cooldown,
	})
	if err != nil {
		return nil, err
	}
	notices := app.NewNotices(accounts, outbox, messages, p.registry, clock,
		app.NoticeOptions{RetiredAddressWindow: cfg.Delivery.RetiredAddressWindow, NewSignIn: cfg.Delivery.Notices.NewSignIn})
	uow := postgres.NewUnitOfWork(p.db, cfg.Database.AcquireTimeout, p.tracing)
	factors, err := newSecondFactor(cfg, p.keys.mac, app.SecondFactorDeps{
		UnitOfWork: uow, Accounts: accounts, Flows: flows, Notices: notices, Clock: clock,
	})
	if err != nil {
		return nil, err
	}
	clients := make(map[string]bool, len(cfg.Clients))
	for _, c := range cfg.Clients {
		clients[c.ID] = true
	}
	ra := cfg.RateLimits.ResetAccount
	return app.NewRecovery(app.RecoveryDeps{
		UnitOfWork: uow, Accounts: accounts, Flows: flows, Challenges: challenges, Factors: factors,
		Sessions: postgres.NewSessions(p.db, fc), Throttles: postgres.NewSignInThrottles(p.db), Notices: notices,
		Outbox: outbox, Audit: postgres.NewAudit(p.db), Hasher: p.hasher, Registry: p.registry, Limits: p.limits,
		IDs: ids, Clock: clock, MAC: mac, Rand: rand.Reader, Logger: p.logger,
	}, app.RecoveryOptions{
		Clients: clients, Via: cfg.Recovery.Via, SMSStepUp: cfg.Recovery.SMSStepUp, FlowTTL: cfg.Links.ResetTTL,
		AccountLimit: app.RateLimit{Limit: ra.Limit, Window: ra.Window}, Password: p.policy,
	})
}

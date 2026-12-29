package main

import (
	"crypto/rand"
	"fmt"
	"slices"
	"time"

	"github.com/arafat-hasan/auth1/internal/adapters/botdefence"
	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/app/tokens"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// knownDeviceWindow is how long after its last session ended a device keeps its own throttle
// bucket (TDD-07 §4).
const knownDeviceWindow = 90 * 24 * time.Hour

// loadSignInCodes checks each client that signs in by code against the registry (for config check
// and serve): its otp_channel must reach an identifier type with sign_in: true, or every request
// for a code would be refused (TDD-08 §3.1).
func loadSignInCodes(cfg *config.Config, registry *identifier.Registry) []*config.Problem {
	var out []*config.Problem
	for i, c := range cfg.Clients {
		if !slices.Contains(c.FirstFactors, config.FactorOTP) || slices.ContainsFunc(registry.Types(), func(name string) bool {
			t, ok := registry.Type(name)
			p, _ := registry.Policy(name)
			return ok && p.SignIn && t.Channel() == message.Channel(c.OTPChannel)
		}) {
			continue
		}
		out = append(out, &config.Problem{Path: fmt.Sprintf("clients[%d].otp_channel", i),
			Message: fmt.Sprintf("no identifier type with sign_in: true is reached by %q", c.OTPChannel)})
	}
	return out
}

// newSignIn builds the sign-in by password and by code, and its completion (TDD-02 §5), on PostgreSQL,
// from the parts registration is built from and the token signer.
func newSignIn(p registrationParts, signer app.TokenSigner) (*app.SignIn, error) {
	cfg := p.cfg
	fc := crypto.NewFieldCrypto(p.keys.fields)
	bidx, err := crypto.NewBlindIndex(p.keys.blindIndex)
	if err != nil {
		return nil, err
	}
	dmac, err := crypto.NewDeviceMAC(p.keys.device)
	if err != nil {
		return nil, err
	}
	ids, clock := system.UUIDv7{}, system.Clock{}
	devices, err := app.NewDeviceCookies(dmac, clock, ids)
	if err != nil {
		return nil, err
	}
	issuer, err := tokens.NewIssuer(tokens.Config{
		Issuer: cfg.HTTP.Issuer, SelfAudience: cfg.Tokens.SelfAudience, AccessTTL: cfg.Tokens.AccessTTL,
	}, signer, clock, ids)
	if err != nil {
		return nil, err
	}
	accounts := postgres.NewAccounts(p.db, fc, bidx)
	outbox, messages := postgres.NewOutbox(p.db, ids), app.NewMessages(p.types)
	notices := app.NewNotices(accounts, outbox, messages, p.registry, clock, newSMSBudget(p),
		app.NoticeOptions{RetiredAddressWindow: cfg.Delivery.RetiredAddressWindow, NewSignIn: cfg.Delivery.Notices.NewSignIn})
	clients := make(map[string]app.SignInClient, len(cfg.Clients))
	for _, c := range cfg.Clients {
		clients[c.ID] = app.SignInClient{
			ID: c.ID, Audience: c.Audience, AllowedRoles: c.AllowedRoles,
			Password:      slices.Contains(c.FirstFactors, config.FactorPassword),
			MFARequired:   c.MFA == config.MFARequired,
			BodyTransport: c.RefreshTransport == config.RefreshBody,
		}
		if slices.Contains(c.FirstFactors, config.FactorOTP) {
			sc := clients[c.ID]
			sc.OTP = message.Channel(c.OTPChannel)
			clients[c.ID] = sc
		}
	}
	uow, flows := postgres.NewUnitOfWork(p.db, cfg.Database.AcquireTimeout, p.tracing), postgres.NewFlows(p.db, fc, bidx)
	factors, err := newSecondFactor(cfg, p.keys.mac, app.SecondFactorDeps{
		UnitOfWork: uow, Accounts: accounts, Flows: flows, Notices: notices, Clock: clock,
	})
	if err != nil {
		return nil, err
	}
	mac, err := crypto.NewMAC(p.keys.mac)
	if err != nil {
		return nil, err
	}
	// Its challenges are codes alone: the link lifetime is not used.
	challenges, err := app.NewChallenges(flows, outbox, messages, mac, ids, clock, newSMSBudget(p), rand.Reader,
		challengeRules(cfg, cfg.Links.VerificationTTL))
	if err != nil {
		return nil, err
	}
	return app.NewSignIn(app.SignInDeps{
		UnitOfWork: uow, Accounts: accounts, Flows: flows, Challenges: challenges, MAC: mac, Sessions: postgres.NewSessions(p.db, fc),
		Throttles: postgres.NewSignInThrottles(p.db), Notices: notices, Audit: postgres.NewAudit(p.db),
		Hasher: p.hasher, Registry: p.registry, Limits: p.limits, Bots: botdefence.AllowAll{}, Access: issuer, Devices: devices,
		Factors: factors, IDs: ids, Clock: clock, Rand: rand.Reader, Logger: p.logger,
	}, app.SignInOptions{
		Clients: clients, Origins: clientOrigins(cfg), FlowTTL: cfg.MFA.SignInFlowTTL, IdleTTL: cfg.Tokens.RefreshIdleTTL,
		AbsoluteTTL: cfg.Tokens.RefreshAbsoluteTTL, KnownDeviceWindow: knownDeviceWindow,
		RestrictedSignIn: cfg.Statuses.RestrictedSignIn,
		Throttle:         throttlePolicy(cfg),
	})
}

// newSecondFactor builds the second factor (TDD-03 §3, TDD-07 §3) from mfa.totp.skew_steps,
// mfa.attempts_per_flow and rate_limits.factor_failures, with the MAC under macKey; d gives the
// rest of its ports.
func newSecondFactor(cfg *config.Config, macKey crypto.Key, d app.SecondFactorDeps) (*app.SecondFactor, error) {
	mac, err := crypto.NewMAC(macKey)
	if err != nil {
		return nil, err
	}
	d.MAC = mac
	return app.NewSecondFactor(d, app.SecondFactorOptions{
		SkewSteps: cfg.MFA.TOTP.SkewSteps, AttemptsPerFlow: cfg.MFA.AttemptsPerFlow,
		Limit: account.FactorLimit{Limit: cfg.RateLimits.FactorFailures.Limit, Window: cfg.RateLimits.FactorFailures.Window},
	})
}

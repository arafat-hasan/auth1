package main

import (
	"crypto/rand"
	"log/slog"
	"time"

	"github.com/uptrace/bun"
	"go.opentelemetry.io/otel/trace"

	"github.com/arafat-hasan/auth1/internal/adapters/botdefence"
	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/password"
)

// The per-address send limits that are not configuration (TDD-07 L-7): one send in the short
// window (otp.resend_after), and an hour as the long window (otp.max_sends_per_hour in it).
const (
	sendsPerShortWindow = 1
	sendWindowLong      = time.Hour
)

// challengeRules are the code and send rules of every flow's challenges, with the lifetime of the
// flow's links.
func challengeRules(cfg *config.Config, linkTTL time.Duration) app.ChallengeRules {
	return app.ChallengeRules{
		OTPLength: cfg.OTP.Length, MaxAttempts: cfg.OTP.MaxAttempts, OTPTTL: cfg.OTP.TTL, LinkTTL: linkTTL,
		Windows:  app.SendWindows{Short: cfg.OTP.ResendAfter, Long: sendWindowLong},
		MaxShort: sendsPerShortWindow, MaxLong: cfg.OTP.MaxSendsPerHour, Cooldown: cfg.OTP.Cooldown,
	}
}

// registrationParts are what the registration flow is built from: the configuration, the pool
// and keys, and the components start-up has already built.
type registrationParts struct {
	cfg      *config.Config
	db       *bun.DB
	keys     *cryptoKeys
	registry *identifier.Registry
	types    *message.Types
	policy   password.Policy
	hasher   app.PasswordHasher
	limits   *app.RateLimits
	tracing  trace.TracerProvider
	logger   *slog.Logger
	outcomes app.Metrics
}

// newRegistration builds the registration flow and resume (TDD-02 §3, §4) on PostgreSQL; signIn
// signs in a completed registration, and emailChange confirms the links of email changes.
func newRegistration(p registrationParts, signIn *app.SignIn, emailChange *app.IdentifierChange) (*app.Registration, error) {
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
	flows := postgres.NewFlows(p.db, fc, bidx, p.outcomes)
	outbox := postgres.NewOutbox(p.db, ids)
	challenges, err := app.NewChallenges(flows, outbox, app.NewMessages(p.types), mac, ids, clock, newSMSBudget(p), p.outcomes, rand.Reader,
		challengeRules(cfg, cfg.Links.VerificationTTL))
	if err != nil {
		return nil, err
	}
	clients := make(map[string]app.RegistrationClient, len(cfg.Clients))
	for _, c := range cfg.Clients {
		clients[c.ID] = app.RegistrationClient{ID: c.ID, SelfRegistration: c.SelfRegistration, DefaultRoles: c.DefaultRoles}
	}
	return app.NewRegistration(app.RegistrationDeps{
		UnitOfWork: postgres.NewUnitOfWork(p.db, cfg.Database.AcquireTimeout, p.tracing),
		Accounts:   postgres.NewAccounts(p.db, fc, bidx), Flows: flows, Challenges: challenges, Outbox: outbox,
		Audit: postgres.NewAudit(p.db), Hasher: p.hasher, Registry: p.registry, Limits: p.limits, Bots: botdefence.AllowAll{},
		IDs: ids, Clock: clock, Rand: rand.Reader, MAC: mac, Logger: p.logger, SignIn: signIn, EmailChange: emailChange, Metrics: p.outcomes,
	}, app.RegistrationOptions{
		Clients: clients, Origins: clientOrigins(cfg), Locales: cfg.Locales.Allowed, FlowTTL: cfg.Flows.PendingRegistrationTTL, Password: p.policy,
		FactorLimit: account.FactorLimit{Limit: cfg.RateLimits.FactorFailures.Limit, Window: cfg.RateLimits.FactorFailures.Window},
	})
}

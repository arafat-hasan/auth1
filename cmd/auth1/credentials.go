package main

import (
	"crypto/rand"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

// credentialPorts are the PostgreSQL adapters the sensitive operations share.
type credentialPorts struct {
	accounts *postgres.Accounts
	flows    *postgres.Flows
	sessions *postgres.Sessions
	uow      *postgres.UnitOfWork
	outbox   *postgres.Outbox
	audit    *postgres.Audit
	mac      *crypto.MAC
	sms      *postgres.SMSBudget
	notices  *app.Notices
	factors  *app.SecondFactor
}

func newCredentialPorts(p registrationParts) (*credentialPorts, error) {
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
	c := &credentialPorts{
		accounts: postgres.NewAccounts(p.db, fc, bidx), flows: postgres.NewFlows(p.db, fc, bidx),
		sessions: postgres.NewSessions(p.db, fc), uow: postgres.NewUnitOfWork(p.db, cfg.Database.AcquireTimeout, p.tracing),
		outbox: postgres.NewOutbox(p.db, system.UUIDv7{}), audit: postgres.NewAudit(p.db), mac: mac,
	}
	c.sms = newSMSBudget(p)
	c.notices = app.NewNotices(c.accounts, c.outbox, app.NewMessages(p.types), p.registry, system.Clock{}, c.sms,
		app.NoticeOptions{RetiredAddressWindow: cfg.Delivery.RetiredAddressWindow, NewSignIn: cfg.Delivery.Notices.NewSignIn})
	c.factors, err = newSecondFactor(cfg, p.keys.mac, app.SecondFactorDeps{
		UnitOfWork: c.uow, Accounts: c.accounts, Flows: c.flows, Notices: c.notices, Clock: system.Clock{},
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// newReauthentication builds the check every sensitive operation makes (TDD-03 §5.1).
func newReauthentication(p registrationParts, c *credentialPorts) (*app.Reauthentication, error) {
	return app.NewReauthentication(app.ReauthDeps{
		UnitOfWork: c.uow, Accounts: c.accounts, Sessions: c.sessions, Throttles: postgres.NewSignInThrottles(p.db),
		Factors: c.factors, Audit: c.audit, Hasher: p.hasher, Limits: p.limits, Logger: p.logger,
	}, app.ReauthOptions{Origins: clientOrigins(p.cfg), Throttle: throttlePolicy(p.cfg)})
}

// newPasswordChange builds the password change (TDD-03 §1.5).
func newPasswordChange(p registrationParts, c *credentialPorts, reauth *app.Reauthentication) (*app.PasswordChange, error) {
	return app.NewPasswordChange(app.PasswordChangeDeps{
		Reauth: reauth, Accounts: c.accounts, Flows: c.flows, Sessions: c.sessions, Notices: c.notices,
		Outbox: c.outbox, Hasher: p.hasher, Registry: p.registry, Clock: system.Clock{},
	}, p.policy)
}

// newMyTOTP builds the account's own TOTP operations (TDD-03 §4.2, §5.2–§5.4).
func newMyTOTP(p registrationParts, c *credentialPorts, reauth *app.Reauthentication) (*app.MyTOTP, error) {
	return app.NewMyTOTP(app.MyTOTPDeps{
		Reauth: reauth, UnitOfWork: c.uow, Accounts: c.accounts, Flows: c.flows, Factors: c.factors,
		Sessions: c.sessions, Outbox: c.outbox, Notices: c.notices, MAC: c.mac, Audit: c.audit, Limits: p.limits, IDs: system.UUIDv7{},
		Clock: system.Clock{}, Rand: rand.Reader, Logger: p.logger,
	}, app.MyTOTPOptions{TOTP: totpOptions(p.cfg), FlowTTL: p.cfg.MFA.ReplacementFlowTTL})
}

// throttlePolicy is rate_limits.sign_in_failures, which sign-in and reauthentication share.
func throttlePolicy(cfg *config.Config) account.ThrottlePolicy {
	f := cfg.RateLimits.SignInFailures
	return account.ThrottlePolicy{Threshold: f.Threshold, FirstDelay: f.FirstDelay, MaxDelay: f.MaxDelay}
}

// totpOptions are mfa.totp.issuer, mfa.totp.label and mfa.recovery_codes.
func totpOptions(cfg *config.Config) app.EnrolmentOptions {
	return app.EnrolmentOptions{
		Issuer: cfg.MFA.TOTP.Issuer, Label: app.TOTPLabel(cfg.MFA.TOTP.Label), RecoveryCodes: cfg.MFA.RecoveryCodes,
	}
}

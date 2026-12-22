package main

import (
	"slices"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/app/tokens"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/bearer"
	"github.com/arafat-hasan/auth1/internal/http/middleware/browser"
	"github.com/arafat-hasan/auth1/internal/http/problem"
)

// newBearer builds the bearer middleware (TDD-04 §1): access tokens of every client's audience
// and the self audience, validated against keys, and each token's session read from PostgreSQL.
func newBearer(p registrationParts, keys app.PublicKeys, pw *problem.Writer) (*bearer.Middleware, error) {
	cfg := p.cfg
	tc := tokens.Config{Issuer: cfg.HTTP.Issuer, SelfAudience: cfg.Tokens.SelfAudience, AccessTTL: cfg.Tokens.AccessTTL}
	for _, c := range cfg.Clients {
		if !slices.Contains(tc.ClientAudiences, c.Audience) {
			tc.ClientAudiences = append(tc.ClientAudiences, c.Audience)
		}
	}
	validator, err := tokens.NewValidator(tc, keys, system.Clock{})
	if err != nil {
		return nil, err
	}
	return bearer.New(bearer.Options{
		BasePath: cfg.HTTP.BasePath, Match: gen.Match(cfg.HTTP.BasePath), Tokens: validator,
		Sessions: postgres.NewSessions(p.db, crypto.NewFieldCrypto(p.keys.fields)), Problems: pw, Logger: p.logger,
		ClearCookie: browser.Cookie(cfg.HTTP.BasePath, "", 0),
	})
}

// newMe builds GET and PATCH /v1/me and GET /v1/me/sessions (TDD-04 §2) on PostgreSQL.
func newMe(p registrationParts) (*app.Me, error) {
	cfg := p.cfg
	fc := crypto.NewFieldCrypto(p.keys.fields)
	bidx, err := crypto.NewBlindIndex(p.keys.blindIndex)
	if err != nil {
		return nil, err
	}
	allowed := make(map[string][]string, len(cfg.Clients))
	for _, c := range cfg.Clients {
		allowed[c.ID] = c.AllowedRoles
	}
	return app.NewMe(app.MeDeps{
		UnitOfWork: postgres.NewUnitOfWork(p.db, cfg.Database.AcquireTimeout, p.tracing),
		Accounts:   postgres.NewAccounts(p.db, fc, bidx), Sessions: postgres.NewSessions(p.db, fc),
		Outbox: postgres.NewOutbox(p.db, system.UUIDv7{}), Audit: postgres.NewAudit(p.db), Registry: p.registry,
		Logger: p.logger,
	}, app.MeOptions{AllowedRoles: allowed, Locales: cfg.Locales.Allowed, Origins: clientOrigins(cfg)})
}

// newMySessions builds the account's own revocations and sign-out (TDD-04 §2) on PostgreSQL.
func newMySessions(p registrationParts) (*app.MySessions, error) {
	cfg := p.cfg
	fc := crypto.NewFieldCrypto(p.keys.fields)
	bidx, err := crypto.NewBlindIndex(p.keys.blindIndex)
	if err != nil {
		return nil, err
	}
	return app.NewMySessions(app.MySessionsDeps{
		UnitOfWork: postgres.NewUnitOfWork(p.db, cfg.Database.AcquireTimeout, p.tracing),
		Accounts:   postgres.NewAccounts(p.db, fc, bidx), Sessions: postgres.NewSessions(p.db, fc),
		Audit: postgres.NewAudit(p.db), Logger: p.logger,
	}, app.MySessionsOptions{Origins: clientOrigins(cfg), Grace: cfg.Tokens.RefreshReuseGrace})
}

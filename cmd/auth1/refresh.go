package main

import (
	"crypto/rand"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/app/tokens"
	"github.com/arafat-hasan/auth1/internal/config"
)

// newRefresh builds the refresh (TDD-04 §3) on PostgreSQL, from the parts registration is built
// from and the token signer.
func newRefresh(p registrationParts, signer app.TokenSigner) (*app.Refresh, error) {
	cfg := p.cfg
	fc := crypto.NewFieldCrypto(p.keys.fields)
	bidx, err := crypto.NewBlindIndex(p.keys.blindIndex)
	if err != nil {
		return nil, err
	}
	ids, clock := system.UUIDv7{}, system.Clock{}
	issuer, err := tokens.NewIssuer(tokens.Config{
		Issuer: cfg.HTTP.Issuer, SelfAudience: cfg.Tokens.SelfAudience, AccessTTL: cfg.Tokens.AccessTTL,
	}, signer, clock, ids)
	if err != nil {
		return nil, err
	}
	clients := make(map[string]app.RefreshClient, len(cfg.Clients))
	for _, c := range cfg.Clients {
		clients[c.ID] = app.RefreshClient{ID: c.ID, Audience: c.Audience, AllowedRoles: c.AllowedRoles, Origins: c.Origins,
			BodyTransport: c.RefreshTransport == config.RefreshBody}
	}
	return app.NewRefresh(app.RefreshDeps{
		UnitOfWork: postgres.NewUnitOfWork(p.db, cfg.Database.AcquireTimeout, p.tracing),
		Sessions:   postgres.NewSessions(p.db, fc), Accounts: postgres.NewAccounts(p.db, fc, bidx), Access: issuer,
		Audit: postgres.NewAudit(p.db), Metrics: p.outcomes, Rand: rand.Reader, Clock: clock, Logger: p.logger,
	}, app.RefreshOptions{Clients: clients, Grace: cfg.Tokens.RefreshReuseGrace, IdleTTL: cfg.Tokens.RefreshIdleTTL})
}

// clientOrigins are each client's own origins, which the use cases that know the client check
// (TDD-04 §4.2).
func clientOrigins(cfg *config.Config) app.ClientOrigins {
	out := app.ClientOrigins{}
	for _, c := range cfg.Clients {
		out[c.ID] = c.Origins
	}
	return out
}

// allowedOrigins is the union of the clients' origins: the CORS allow-list (TDD-04 §4.2).
func allowedOrigins(cfg *config.Config) []string {
	var out []string
	for _, c := range cfg.Clients {
		out = append(out, c.Origins...)
	}
	return out
}

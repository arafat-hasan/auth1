package main

import (
	"crypto/rand"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
)

// newInvitations builds invitations (TDD-02 §8) on PostgreSQL, over the registration an accepted
// one continues as. The invitation link lives links.invitation_ttl, and so does its flow; the
// verifications opened at acceptance are registration's own.
func newInvitations(p registrationParts, registration *app.Registration) (*app.Invitations, error) {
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
	ids := system.UUIDv7{}
	challenges, err := app.NewChallenges(postgres.NewFlows(p.db, fc, bidx), postgres.NewOutbox(p.db, ids),
		app.NewMessages(p.types), mac, ids, system.Clock{}, rand.Reader, challengeRules(cfg, cfg.Links.InvitationTTL))
	if err != nil {
		return nil, err
	}
	uow := postgres.NewUnitOfWork(p.db, cfg.Database.AcquireTimeout, p.tracing)
	idem, err := app.NewIdempotency(uow, uow, postgres.NewIdempotencyKeys(p.db, fc), cfg.Retention.IdempotencyKeys)
	if err != nil {
		return nil, err
	}
	clients := make(map[string]app.InvitationClient, len(cfg.Clients))
	for _, c := range cfg.Clients {
		clients[c.ID] = app.InvitationClient{AllowedRoles: c.AllowedRoles, Links: c.LinkBaseURL != ""}
	}
	return app.NewInvitations(app.InvitationDeps{
		Idempotency: idem, Registration: registration, Challenges: challenges, Records: postgres.NewDirectory(p.db, fc, bidx),
	}, app.InvitationOptions{Clients: clients, DefaultLocale: cfg.Locales.Default, Roles: cfg.Roles.Catalog, FlowTTL: cfg.Links.InvitationTTL})
}

package main

import (
	"log/slog"

	"github.com/uptrace/bun"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
)

// newResolver builds the delivery resolver (TDD-06 §6) on db: the capture adapter's in-process
// resolver (and direct's, WP-45), and the hook. Links take each client's link_base_url.
func newResolver(cfg *config.Config, db *bun.DB, fc app.FieldCrypto, logger *slog.Logger) (*app.Resolver, error) {
	links := make(map[string]string, len(cfg.Clients))
	for _, c := range cfg.Clients {
		if c.LinkBaseURL != "" {
			links[c.ID] = c.LinkBaseURL
		}
	}
	return app.NewResolver(app.ResolverOptions{
		Store: postgres.NewDeliveryReferences(db, fc, logger), Audit: postgres.NewAudit(db), Links: links,
		RetiredWindow: cfg.Delivery.RetiredAddressWindow, Logger: logger,
	})
}

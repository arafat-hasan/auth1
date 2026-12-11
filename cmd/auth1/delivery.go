package main

import (
	"fmt"
	"log/slog"

	"github.com/go-chi/chi/v5"

	"github.com/arafat-hasan/auth1/internal/adapters/delivery/capture"
	"github.com/arafat-hasan/auth1/internal/adapters/delivery/direct"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
)

// newDelivery builds the delivery adapter delivery.adapter names (SDD D-16), with the
// development-only routes it serves, if any. The capture adapter exists only in development: it
// is refused here as well as by Validate (T-17). The direct adapter is built from the parts
// loadDirect loaded. The notification adapter arrives with WP-44; until then there is no adapter
// for it and the MessageDelivery is nil, which serve refuses at start-up rather than run the relay
// without.
func newDelivery(cfg *config.Config, resolver app.DeliveryResolver, clock app.Clock, parts *directParts,
	logger *slog.Logger,
) (app.MessageDelivery, func(chi.Router), error) {
	switch cfg.Delivery.Adapter {
	case config.DeliveryDirect:
		if parts == nil {
			return nil, nil, fmt.Errorf("delivery.adapter: direct without its templates and transports")
		}
		a, err := direct.New(direct.Options{Resolver: resolver, Templates: parts.templates, Mail: parts.mail,
			SMS: parts.sms, Logger: logger})
		return a, nil, err
	case config.DeliveryCapture:
	default:
		return nil, nil, nil
	}
	if cfg.App.Environment != config.EnvDevelopment {
		return nil, nil, fmt.Errorf("delivery.adapter: capture is for development only, not %s", cfg.App.Environment)
	}
	inbox := capture.New(resolver, clock)
	return inbox, inbox.Routes, nil
}

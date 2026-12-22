package main

import (
	"fmt"
	"log/slog"
	"slices"

	"github.com/go-chi/chi/v5"

	"github.com/arafat-hasan/auth1/internal/adapters/delivery/capture"
	"github.com/arafat-hasan/auth1/internal/adapters/delivery/direct"
	"github.com/arafat-hasan/auth1/internal/adapters/delivery/notification"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/http/gen"
)

// newDelivery builds the delivery adapter delivery.adapter names (SDD D-16), with the
// development-only routes it serves, if any. The notification adapter POSTs references only and
// never resolves them: the notification service calls the resolver hook (TDD-06 §8.1). The
// capture adapter exists only in development: it is refused here as well as by Validate (T-17).
// The direct adapter is built from the parts loadDirect loaded. An adapter it does not know is
// an error.
func newDelivery(cfg *config.Config, resolver app.DeliveryResolver, clock app.Clock, parts *directParts,
	logger *slog.Logger,
) (app.MessageDelivery, func(chi.Router), error) {
	switch cfg.Delivery.Adapter {
	case config.DeliveryNotification:
		a, err := notification.New(notification.Options{URL: cfg.Delivery.Notification.RequestURL, UserAgent: "auth1/" + version})
		if err != nil {
			return nil, nil, fmt.Errorf("delivery.notification.request_url: %w", err)
		}
		return a, nil, nil
	case config.DeliveryDirect:
		if parts == nil {
			return nil, nil, fmt.Errorf("delivery.adapter: direct without its templates and transports")
		}
		a, err := direct.New(direct.Options{Resolver: resolver, Templates: parts.templates, Mail: parts.mail,
			SMS: parts.sms, Logger: logger})
		return a, nil, err
	case config.DeliveryCapture:
	default:
		return nil, nil, fmt.Errorf("delivery.adapter: %q has no adapter", cfg.Delivery.Adapter)
	}
	if cfg.App.Environment != config.EnvDevelopment {
		return nil, nil, fmt.Errorf("delivery.adapter: capture is for development only, not %s", cfg.App.Environment)
	}
	inbox := capture.New(resolver, clock)
	return inbox, inbox.Routes, nil
}

// resolveScope is the scope the resolver hook needs (x-auth1-scope in api/openapi.yaml).
var resolveScope = gen.Operations["resolveDeliveryReferences"].Scope

// warnResolverCallers warns when the notification adapter is in use and the notification service
// could not call the resolver hook: service_auth.mode is unset (development only), so the hook
// accepts no caller, or no service_auth.callers entry holds its scope. It could then resolve no
// reference, so nothing would be delivered (TDD-06 §6, §8.1). serve logs it; config check prints
// it.
func warnResolverCallers(logger *slog.Logger, cfg *config.Config) {
	if cfg.Delivery.Adapter != config.DeliveryNotification {
		return
	}
	if cfg.ServiceAuth.Mode == "" {
		logger.Warn("service_auth.mode is unset, so the resolver hook accepts no caller: the notification service cannot resolve references, so nothing is delivered")
		return
	}
	for _, c := range cfg.ServiceAuth.Callers {
		if slices.Contains(c.Scopes, resolveScope) {
			return
		}
	}
	logger.Warn("no service_auth.callers entry has " + resolveScope + ": the notification service cannot resolve references, so nothing is delivered")
}

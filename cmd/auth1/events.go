package main

import (
	"errors"
	"log/slog"

	"github.com/uptrace/bun"
	"go.opentelemetry.io/otel/trace"

	"github.com/arafat-hasan/auth1/internal/adapters/amqp"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/telemetry"
	"github.com/arafat-hasan/auth1/internal/worker/relay"
)

// loadPublisher builds the event publisher from amqp.url_file (TDD-08 §3.1). In development an
// empty file gives no publisher and no error: the event relay is off, and events wait in the
// outbox. Elsewhere an empty file, or a URL that is not amqps, is refused. It does not connect.
func loadPublisher(cfg *config.Config, logger *slog.Logger) (*amqp.Publisher, error) {
	p, err := amqp.NewPublisher(amqp.Options{
		URLFile: cfg.AMQP.URLFile, Env: cfg.App.Environment,
		Exchange: cfg.Events.Exchange, Source: cfg.Events.Source,
		PublishTimeout: cfg.Outbox.PublishTimeout, Logger: logger,
	})
	if errors.Is(err, amqp.ErrNoURL) && cfg.App.Environment == config.EnvDevelopment {
		return nil, nil
	}
	return p, err
}

// newEventRelay builds the event relay on db for the publisher (TDD-06 §3.1), woken by listener's
// event notifications, with the backlog gauges labelled destination event.
func newEventRelay(cfg *config.Config, db *bun.DB, listener *postgres.Listener, publisher *amqp.Publisher,
	metrics *telemetry.Metrics, tp trace.TracerProvider, logger *slog.Logger,
) (*relay.Events, error) {
	age, err := metrics.Gauge("auth1_outbox_age_seconds")
	if err != nil {
		return nil, err
	}
	parked, err := metrics.Gauge("auth1_outbox_parked")
	if err != nil {
		return nil, err
	}
	return relay.NewEvents(relay.EventOptions{
		Outbox:    postgres.NewEventOutbox(db, postgres.NewUnitOfWork(db, cfg.Database.AcquireTimeout, tp)),
		Publisher: publisher, Wake: listener.Wake("event"),
		PollInterval: cfg.Outbox.PollInterval, BatchSize: cfg.Outbox.BatchSize, MaxAttempts: cfg.Outbox.MaxAttempts,
		PublishTimeout: cfg.Outbox.PublishTimeout, Logger: logger, Age: age, Parked: parked,
	})
}

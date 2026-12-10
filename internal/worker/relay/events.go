package relay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/arafat-hasan/auth1/internal/app"
)

// Defaults of the event relay. TDD-06 names no configuration for them.
const (
	// DefaultPublishers is how many events one relay publishes at once: the event destination's
	// pool, apart from the delivery relay's (TDD-06 §9).
	DefaultPublishers = 8
	// DefaultEventLease is how long a claimed event stays leased: past a publish and its outcome
	// write, so an event is claimed again only when its relay has died or stalled.
	DefaultEventLease = 30 * time.Second
)

// The last_error of an event whose type is not in the catalogue, parked at its first claim.
const errUnknownType = "parked: unknown type"

// eventDestination labels the event relay's gauges (TDD-08 §5.2).
var eventDestination = metric.WithAttributeSet(attribute.NewSet(attribute.String("destination", "event")))

// EventOptions configure the event relay.
type EventOptions struct {
	// Outbox and Publisher are required.
	Outbox    app.EventOutbox
	Publisher app.EventPublisher
	// Wake is signalled when events may be due (the LISTEN channel); nil polls only.
	Wake <-chan struct{}
	// PollInterval, BatchSize, MaxAttempts and PublishTimeout are outbox.poll_interval,
	// batch_size, max_attempts and publish_timeout. The publisher applies PublishTimeout; the
	// relay checks the lease against it.
	PollInterval   time.Duration
	BatchSize      int
	MaxAttempts    int
	PublishTimeout time.Duration
	// Publishers, Lease and StatsInterval default, when zero, to DefaultPublishers,
	// DefaultEventLease and DefaultStatsInterval. Lease must exceed PublishTimeout plus the
	// outcome write.
	Publishers    int
	Lease         time.Duration
	StatsInterval time.Duration
	// Jitter returns a value in [-1, 1] for Backoff; nil draws it at random.
	Jitter func() float64
	Logger *slog.Logger
	// Age and Parked are auth1_outbox_age_seconds and auth1_outbox_parked; nil records nothing.
	Age, Parked metric.Float64Gauge
}

// Events relays event rows to the broker (TDD-06 §3.1). Each claim returns at most one event per
// account, the earliest unpublished, and the next is claimable only once it is published, so one
// account's events go out in version order across every replica (I-8).
type Events struct {
	o    EventOptions
	loop leaseLoop
}

// NewEvents returns the event relay. It refuses a missing outbox or publisher, and a lease that a
// publish could outlast.
func NewEvents(o EventOptions) (*Events, error) {
	if o.Outbox == nil {
		return nil, errors.New("event relay: no outbox")
	}
	if o.Publisher == nil {
		return nil, errors.New("event relay: no publisher")
	}
	if o.BatchSize <= 0 || o.MaxAttempts <= 0 || o.PollInterval <= 0 || o.PublishTimeout <= 0 {
		return nil, errors.New("event relay: poll interval, batch size, max attempts and publish timeout must be positive")
	}
	if o.Publishers <= 0 {
		o.Publishers = DefaultPublishers
	}
	if o.Lease <= 0 {
		o.Lease = DefaultEventLease
	}
	if o.StatsInterval <= 0 {
		o.StatsInterval = DefaultStatsInterval
	}
	if o.Lease <= o.PublishTimeout+outcomeTimeout {
		return nil, fmt.Errorf("event relay: lease %v must exceed the publish timeout %v plus %v", o.Lease, o.PublishTimeout, outcomeTimeout)
	}
	if o.Jitter == nil {
		o.Jitter = func() float64 { return 2*rand.Float64() - 1 } //nolint:gosec // jitter, not a secret
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Age == nil {
		o.Age = noop.Float64Gauge{}
	}
	if o.Parked == nil {
		o.Parked = noop.Float64Gauge{}
	}
	e := &Events{o: o}
	e.loop = leaseLoop{
		what: "events", workers: o.Publishers, batch: o.BatchSize, poll: o.PollInterval,
		stats: o.StatsInterval, wake: o.Wake, logger: o.Logger,
		// While the publisher has no broker connection, or the broker blocks it, nothing is
		// claimed: an outage spends no attempts and parks nothing (TDD-06 §3.1, SDD §13).
		ready: o.Publisher.Connected,
		claim: e.claim,
		record: func(ctx context.Context) {
			recordStats(ctx, o.Outbox.Stats, o.Age, o.Parked, eventDestination, o.Logger, "event")
		},
	}
	return e, nil
}

// Run relays until ctx ends, then stops claiming and returns nil once the publishes in flight
// have finished and been recorded. An event published but not recorded, because the process died,
// is published again by another replica when its lease ends, with the same id (SDD R-2).
func (e *Events) Run(ctx context.Context) error { return e.loop.run(ctx) }

// claim leases up to n events, each published on a worker of its own.
func (e *Events) claim(ctx context.Context, n int) ([]func(), int, error) {
	claim, err := e.o.Outbox.Claim(ctx, n, e.o.Lease)
	if err != nil {
		return nil, 0, err
	}
	work := make([]func(), 0, len(claim.Rows))
	for _, c := range claim.Rows {
		work = append(work, func() { e.publish(ctx, c) })
	}
	return work, claim.Locked, nil
}

// publish publishes one event and records the outcome. Both outlive ctx: the publisher bounds the
// publish by its timeout, and the outcome write has its own, so a stop does not abandon an event
// the broker has confirmed.
func (e *Events) publish(ctx context.Context, c app.ClaimedEvent) {
	octx := context.WithoutCancel(ctx)
	version, known := app.EventDataVersion(c.Row.Type)
	var perr error
	if known {
		perr = e.o.Publisher.Publish(octx, c.Row, version)
	}

	wctx, cancel := context.WithTimeout(octx, outcomeTimeout)
	defer cancel()
	var err error
	switch {
	case !known:
		err = e.park(wctx, c, errUnknownType)
	case perr == nil:
		err = e.o.Outbox.Publish(wctx, c)
	case errors.Is(perr, app.ErrBrokerUnavailable):
		// An outage, never parked for and not counted (TDD-06 §3.1): the account's later events
		// would wait on an operator for a broker that comes back.
		err = e.o.Outbox.Defer(wctx, c, Backoff(c.Attempt, e.o.Jitter()), lastError(perr.Error()))
	case !errors.Is(perr, app.ErrPublishRejected):
		// The event itself cannot be published; retrying cannot help.
		err = e.park(wctx, c, lastError("parked: "+perr.Error()))
	case c.Attempt >= e.o.MaxAttempts:
		err = e.park(wctx, c, lastError("parked: attempts exhausted: "+perr.Error()))
	default:
		err = e.o.Outbox.Retry(wctx, c, Backoff(c.Attempt, e.o.Jitter()), lastError(perr.Error()))
	}
	logOutcome(e.o.Logger, "event", c.Row.ID.String(), err)
}

// park parks the event and logs it with its id, type and reason, never its data (G-6): a parked
// event holds back its account's later events until an operator acts (TDD-08 §6.5).
func (e *Events) park(ctx context.Context, c app.ClaimedEvent, reason string) error {
	if err := e.o.Outbox.Park(ctx, c, reason); err != nil {
		return err
	}
	e.o.Logger.LogAttrs(ctx, slog.LevelWarn, "event parked",
		slog.String("row", c.Row.ID.String()), slog.String("type", c.Row.Type), slog.String("reason", reason))
	return nil
}

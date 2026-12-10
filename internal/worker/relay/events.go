package relay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"
	"unicode/utf8"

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
	o EventOptions
	// claimFailing is set while claims fail, so an outage is logged once. Only Run's goroutine
	// reads and writes it.
	claimFailing bool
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
	return &Events{o: o}, nil
}

// Run relays until ctx ends, then stops claiming and returns nil once the publishes in flight
// have finished and been recorded. An event published but not recorded, because the process died,
// is published again by another replica when its lease ends, with the same id (SDD R-2).
func (e *Events) Run(ctx context.Context) error {
	busy := make(chan struct{}, e.o.Publishers) // one token per publish in flight
	freed := make(chan struct{}, 1)             // a publish finished: claim again
	var wg sync.WaitGroup
	defer wg.Wait()

	poll := time.NewTicker(e.o.PollInterval)
	defer poll.Stop()
	stats := time.NewTicker(e.o.StatsInterval)
	defer stats.Stop()
	e.recordStats(ctx)

	for {
		e.claim(ctx, busy, freed, &wg)
		select {
		case <-ctx.Done():
			return nil
		case <-e.o.Wake:
		case <-poll.C:
		case <-freed:
		case <-stats.C:
			e.recordStats(ctx)
		}
	}
}

// claim claims events for the idle publishers and starts a publish for each, until a claim comes
// back short or every publisher is busy. While the publisher has no broker connection it claims
// nothing: an outage spends no attempts and parks nothing (TDD-06 §3.1, SDD §13).
func (e *Events) claim(ctx context.Context, busy chan struct{}, freed chan struct{}, wg *sync.WaitGroup) {
	for ctx.Err() == nil && e.o.Publisher.Connected() {
		n := min(cap(busy)-len(busy), e.o.BatchSize)
		if n == 0 {
			return
		}
		claim, err := e.o.Outbox.Claim(ctx, n, e.o.Lease)
		if err != nil {
			if ctx.Err() == nil && !e.claimFailing {
				e.claimFailing = true
				e.o.Logger.Error("claim events", slog.Any("error", err))
			}
			return
		}
		if e.claimFailing {
			e.claimFailing = false
			e.o.Logger.Info("claim events recovered")
		}
		for _, c := range claim.Rows {
			busy <- struct{}{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				e.publish(ctx, c)
				<-busy
				select {
				case freed <- struct{}{}:
				default:
				}
			}()
		}
		if claim.Locked < n {
			return
		}
	}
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
	switch {
	case errors.Is(err, app.ErrClaimLost):
		e.o.Logger.Info("event claim lost before its outcome was recorded", slog.String("row", c.Row.ID.String()))
	case err != nil:
		// The row stays leased, and is published again when the lease ends.
		e.o.Logger.Error("record event outcome", slog.String("row", c.Row.ID.String()), slog.Any("error", err))
	}
}

// maxLastError bounds last_error: a failure can carry the broker's reason text.
const maxLastError = 512

// lastError cuts s to maxLastError bytes on a rune boundary.
func lastError(s string) string {
	if len(s) <= maxLastError {
		return s
	}
	cut := maxLastError
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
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

// recordStats refreshes the backlog gauges. A failure is logged and the gauges keep their values.
func (e *Events) recordStats(ctx context.Context) {
	st, err := e.o.Outbox.Stats(ctx)
	if err != nil {
		if ctx.Err() == nil {
			e.o.Logger.Error("read event backlog", slog.Any("error", err))
		}
		return
	}
	e.o.Age.Record(ctx, st.OldestAge.Seconds(), eventDestination)
	e.o.Parked.Record(ctx, float64(st.Parked), eventDestination)
}

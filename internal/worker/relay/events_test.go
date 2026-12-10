package relay_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
	"github.com/arafat-hasan/auth1/internal/worker/relay"
)

// fakeEventOutbox hands out queued event rows and records the outcome writes.
type fakeEventOutbox struct {
	mu       sync.Mutex
	queue    []app.ClaimedEvent
	claims   int
	calls    []call
	stats    app.OutboxStats
	recorded chan struct{}
	finish   error // returned by every outcome write, after recording it
}

func newFakeEventOutbox(rows ...app.ClaimedEvent) *fakeEventOutbox {
	return &fakeEventOutbox{queue: rows, recorded: make(chan struct{}, 100)}
}

func (f *fakeEventOutbox) Claim(_ context.Context, n int, _ time.Duration) (app.EventClaim, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claims++
	k := min(n, len(f.queue))
	c := app.EventClaim{Rows: f.queue[:k], Locked: k}
	f.queue = f.queue[k:]
	return c, nil
}

func (f *fakeEventOutbox) record(c call) error {
	f.mu.Lock()
	f.calls = append(f.calls, c)
	err := f.finish
	f.mu.Unlock()
	f.recorded <- struct{}{}
	return err
}

func (f *fakeEventOutbox) Publish(_ context.Context, c app.ClaimedEvent) error {
	return f.record(call{Op: "publish", ID: c.Row.ID, Attempt: c.Attempt})
}

func (f *fakeEventOutbox) Retry(_ context.Context, c app.ClaimedEvent, delay time.Duration, reason string) error {
	return f.record(call{Op: "retry", ID: c.Row.ID, Text: reason, Delay: delay, Attempt: c.Attempt})
}

func (f *fakeEventOutbox) Park(_ context.Context, c app.ClaimedEvent, reason string) error {
	return f.record(call{Op: "park", ID: c.Row.ID, Text: reason, Attempt: c.Attempt})
}

func (f *fakeEventOutbox) Defer(_ context.Context, c app.ClaimedEvent, delay time.Duration, reason string) error {
	return f.record(call{Op: "defer", ID: c.Row.ID, Text: reason, Delay: delay, Attempt: c.Attempt})
}

func (f *fakeEventOutbox) Stats(context.Context) (app.OutboxStats, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stats, nil
}

func (f *fakeEventOutbox) claimCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.claims
}

func (f *fakeEventOutbox) waitCalls(t *testing.T, n int) []call {
	t.Helper()
	for range n {
		select {
		case <-f.recorded:
		case <-time.After(5 * time.Second):
			t.Fatalf("waited 5s for %d outcome writes", n)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]call(nil), f.calls...)
}

// claimedEvent is a claimed event of type typ at attempt; its data holds an address, which must
// never be logged.
func claimedEvent(n, attempt int, typ string) app.ClaimedEvent {
	id := uuid.MustParse(fmt.Sprintf("00000000-0000-7000-8000-%012d", n))
	return app.ClaimedEvent{Attempt: attempt, Row: app.EventRow{
		ID: id, Type: typ, AccountID: uuid.New(), AccountVersion: int64(n),
		Data: []byte(`{"note":"ada@example.org"}`),
	}}
}

func eventOptions(o app.EventOutbox, p app.EventPublisher) relay.EventOptions {
	return relay.EventOptions{
		Outbox: o, Publisher: p, PollInterval: time.Hour, BatchSize: 100, MaxAttempts: 3,
		PublishTimeout: time.Second, Jitter: func() float64 { return 0.5 },
		Logger: slog.New(slog.DiscardHandler),
	}
}

// startEvents runs the event relay until the test ends and returns its stop function.
func startEvents(t *testing.T, o relay.EventOptions) (stop func() error) {
	t.Helper()
	r, err := relay.NewEvents(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	var once sync.Once
	var runErr error
	stop = func() error {
		once.Do(func() {
			cancel()
			select {
			case runErr = <-done:
			case <-time.After(10 * time.Second):
				runErr = errors.New("Run did not return within 10s of cancel")
			}
		})
		return runErr
	}
	t.Cleanup(func() {
		if err := stop(); err != nil {
			t.Error(err)
		}
	})
	return stop
}

func TestNewEventsRefuses(t *testing.T) {
	t.Parallel()
	o, p := newFakeEventOutbox(), fakes.NewEventPublisher()
	tests := map[string]func(*relay.EventOptions){
		"no outbox":            func(e *relay.EventOptions) { e.Outbox = nil },
		"no publisher":         func(e *relay.EventOptions) { e.Publisher = nil },
		"no batch":             func(e *relay.EventOptions) { e.BatchSize = 0 },
		"no attempts":          func(e *relay.EventOptions) { e.MaxAttempts = 0 },
		"no poll":              func(e *relay.EventOptions) { e.PollInterval = 0 },
		"no publish timeout":   func(e *relay.EventOptions) { e.PublishTimeout = 0 },
		"lease within publish": func(e *relay.EventOptions) { e.Lease = 2 * time.Second },
	}
	for name, change := range tests {
		opt := eventOptions(o, p)
		change(&opt)
		if _, err := relay.NewEvents(opt); err == nil {
			t.Errorf("%s: NewEvents accepted it", name)
		}
	}
	if _, err := relay.NewEvents(eventOptions(o, p)); err != nil {
		t.Errorf("NewEvents = %v", err)
	}
}

// TestEventsPublishes checks the happy path: a claimed event is published with its catalogue
// version and recorded published.
func TestEventsPublishes(t *testing.T) {
	t.Parallel()
	o, p := newFakeEventOutbox(claimedEvent(1, 1, app.EventDeleted)), fakes.NewEventPublisher()
	startEvents(t, eventOptions(o, p))
	got := o.waitCalls(t, 1)
	if got[0].Op != "publish" || got[0].Attempt != 1 {
		t.Errorf("outcome = %+v, want published", got[0])
	}
	rows, versions := p.Published()
	if len(rows) != 1 || rows[0].Type != app.EventDeleted || versions[0] != 1 {
		t.Errorf("published %v %v", rows, versions)
	}
}

// TestEventsNoClaimWhileDisconnected checks TDD-06 §3.1's broker-down rule: with the publisher
// disconnected, the relay claims nothing, so no attempt is spent; once connected it claims.
func TestEventsNoClaimWhileDisconnected(t *testing.T) {
	t.Parallel()
	o, p := newFakeEventOutbox(claimedEvent(1, 1, app.EventDeleted)), fakes.NewEventPublisher()
	p.Disconnect()
	wake := make(chan struct{})
	opt := eventOptions(o, p)
	opt.PollInterval, opt.Wake = 5*time.Millisecond, wake
	startEvents(t, opt)
	for range 5 {
		wake <- struct{}{}
	}
	time.Sleep(100 * time.Millisecond)
	if n := o.claimCount(); n != 0 {
		t.Fatalf("%d claims while disconnected, want none", n)
	}
	p.Connect()
	if got := o.waitCalls(t, 1); got[0].Op != "publish" {
		t.Errorf("outcome after connecting = %+v", got[0])
	}
}

// TestEventsRetryBackoff checks that a failed publish below max_attempts is made due again after
// Backoff, with the failure as its last error: a rejection is retried, an outage deferred with its
// attempt given back.
func TestEventsRetryBackoff(t *testing.T) {
	t.Parallel()
	for failure, op := range map[error]string{app.ErrPublishRejected: "retry", app.ErrBrokerUnavailable: "defer"} {
		o, p := newFakeEventOutbox(claimedEvent(1, 2, app.EventDeleted)), fakes.NewEventPublisher()
		p.FailNext(fmt.Errorf("%w: nack", failure))
		startEvents(t, eventOptions(o, p))
		got := o.waitCalls(t, 1)
		want := call{Op: op, ID: claimedEvent(1, 2, "").Row.ID, Delay: relay.Backoff(2, 0.5), Attempt: 2,
			Text: fmt.Sprintf("%v: nack", failure)}
		if diff := cmp.Diff(want, got[0]); diff != "" {
			t.Errorf("%v: outcome (-want +got):\n%s", failure, diff)
		}
	}
}

// TestEventsParkAtMaxAttempts checks that a failure at max_attempts parks the row.
func TestEventsParkAtMaxAttempts(t *testing.T) {
	t.Parallel()
	o, p := newFakeEventOutbox(claimedEvent(1, 3, app.EventDeleted)), fakes.NewEventPublisher()
	p.FailNext(app.ErrPublishRejected)
	startEvents(t, eventOptions(o, p))
	got := o.waitCalls(t, 1)
	if got[0].Op != "park" || !strings.HasPrefix(got[0].Text, "parked: attempts exhausted") {
		t.Errorf("outcome = %+v, want parked, attempts exhausted", got[0])
	}
}

// TestEventsOutageNeverParks checks TDD-06 §3.1: a publish that loses the broker, at or past
// max_attempts, is deferred with the backoff, giving its attempt back, and never parked.
func TestEventsOutageNeverParks(t *testing.T) {
	t.Parallel()
	o, p := newFakeEventOutbox(claimedEvent(1, 7, app.EventDeleted)), fakes.NewEventPublisher()
	p.FailNext(fmt.Errorf("%w: no confirm within 5s", app.ErrBrokerUnavailable))
	startEvents(t, eventOptions(o, p))
	got := o.waitCalls(t, 1)
	if got[0].Op != "defer" || got[0].Delay != relay.Backoff(7, 0.5) {
		t.Errorf("outcome = %+v, want deferred after Backoff(7), its attempt given back", got[0])
	}
}

// TestEventsLastErrorBounded checks that the reason stored as last_error is cut to 512 bytes on a
// rune boundary: broker reason text is not ours to bound.
func TestEventsLastErrorBounded(t *testing.T) {
	t.Parallel()
	o, p := newFakeEventOutbox(claimedEvent(1, 1, app.EventDeleted)), fakes.NewEventPublisher()
	p.FailNext(fmt.Errorf("%w: %s", app.ErrPublishRejected, strings.Repeat("é", 600)))
	startEvents(t, eventOptions(o, p))
	got := o.waitCalls(t, 1)
	if n := len(got[0].Text); n > 512 || !utf8.ValidString(got[0].Text) {
		t.Errorf("last error is %d bytes, valid UTF-8 %v", n, utf8.ValidString(got[0].Text))
	}
}

// TestEventsUnknownTypeParked checks that a type not in the catalogue is parked unpublished:
// its dataversion is unknown, so no consumer could read it.
func TestEventsUnknownTypeParked(t *testing.T) {
	t.Parallel()
	o, p := newFakeEventOutbox(claimedEvent(1, 1, "account.unknown")), fakes.NewEventPublisher()
	startEvents(t, eventOptions(o, p))
	got := o.waitCalls(t, 1)
	if got[0].Op != "park" || got[0].Text != "parked: unknown type" {
		t.Errorf("outcome = %+v, want parked: unknown type", got[0])
	}
	if rows, _ := p.Published(); len(rows) != 0 {
		t.Errorf("published %v", rows)
	}
}

// TestEventsInvalidDataParked checks that an event the publisher refuses for its own content,
// not for the broker, is parked at once: retrying cannot help.
func TestEventsInvalidDataParked(t *testing.T) {
	t.Parallel()
	o, p := newFakeEventOutbox(claimedEvent(1, 1, app.EventDeleted)), fakes.NewEventPublisher()
	p.FailNext(errors.New("event data is not a JSON object"))
	startEvents(t, eventOptions(o, p))
	got := o.waitCalls(t, 1)
	if got[0].Op != "park" || got[0].Text != "parked: event data is not a JSON object" {
		t.Errorf("outcome = %+v", got[0])
	}
}

// TestEventsParkedLogHasNoBody checks G-6: a parked event is logged at warn with its id, type
// and reason, never its data.
func TestEventsParkedLogHasNoBody(t *testing.T) {
	t.Parallel()
	o, p := newFakeEventOutbox(claimedEvent(1, 1, "account.unknown")), fakes.NewEventPublisher()
	var logs syncBuffer
	opt := eventOptions(o, p)
	opt.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	startEvents(t, opt)
	o.waitCalls(t, 1)
	want := `level=WARN msg="event parked" row=` + claimedEvent(1, 1, "").Row.ID.String() +
		` type=account.unknown reason="parked: unknown type"`
	for deadline := time.Now().Add(5 * time.Second); logs.count(want) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no log line %s", want)
		}
	}
	if logs.count("ada@example.org") != 0 {
		t.Error("the event's data was logged")
	}
}

// TestEventsClaimLostLogged checks that an outcome write that finds the lease gone is logged, not
// treated as a failure.
func TestEventsClaimLostLogged(t *testing.T) {
	t.Parallel()
	o, p := newFakeEventOutbox(claimedEvent(1, 1, app.EventDeleted)), fakes.NewEventPublisher()
	o.finish = app.ErrClaimLost
	var logs syncBuffer
	opt := eventOptions(o, p)
	opt.Logger = slog.New(slog.NewTextHandler(&logs, nil))
	startEvents(t, opt)
	o.waitCalls(t, 1)
	for deadline := time.Now().Add(5 * time.Second); logs.count(`msg="event claim lost before its outcome was recorded"`) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the lost claim was not logged")
		}
	}
	if logs.count("level=ERROR") != 0 {
		t.Error("a lost claim was logged as an error")
	}
}

// TestEventsStopWaitsForInFlight checks that Run, cancelled, returns only once the publish in
// flight has finished and its outcome is recorded.
func TestEventsStopWaitsForInFlight(t *testing.T) {
	t.Parallel()
	o, p := newFakeEventOutbox(claimedEvent(1, 1, app.EventDeleted)), fakes.NewEventPublisher()
	release := p.Block()
	stop := startEvents(t, eventOptions(o, p))
	<-p.Entered()
	stopped := make(chan error, 1)
	go func() { stopped <- stop() }()
	select {
	case err := <-stopped:
		t.Fatalf("Run returned with a publish in flight: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	if got := o.waitCalls(t, 1); got[0].Op != "publish" {
		t.Errorf("outcome = %+v, want published", got[0])
	}
}

// TestEventsRecordsMetrics checks TDD-08 §5.2: the event backlog with destination event.
func TestEventsRecordsMetrics(t *testing.T) {
	t.Parallel()
	o, p := newFakeEventOutbox(), fakes.NewEventPublisher()
	o.stats = app.OutboxStats{OldestAge: 42 * time.Second, Parked: 3}
	reader := sdkmetric.NewManualReader()
	meter := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")
	age, err := meter.Float64Gauge("auth1_outbox_age_seconds")
	if err != nil {
		t.Fatal(err)
	}
	parked, err := meter.Float64Gauge("auth1_outbox_parked")
	if err != nil {
		t.Fatal(err)
	}
	opt := eventOptions(o, p)
	opt.Age, opt.Parked, opt.StatsInterval = age, parked, 10*time.Millisecond
	startEvents(t, opt)

	want := map[string]float64{"auth1_outbox_age_seconds": 42, "auth1_outbox_parked": 3}
	var got map[string]float64
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(t.Context(), &rm); err != nil {
			t.Fatal(err)
		}
		got = map[string]float64{}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				for _, dp := range m.Data.(metricdata.Gauge[float64]).DataPoints {
					if d, _ := dp.Attributes.Value("destination"); d.AsString() == "event" {
						got[m.Name] = dp.Value
					}
				}
			}
		}
		if cmp.Equal(want, got) {
			return
		}
	}
	t.Errorf("gauges = %v, want %v", got, want)
}

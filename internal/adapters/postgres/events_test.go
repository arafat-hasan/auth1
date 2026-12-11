package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"go.opentelemetry.io/otel/trace"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
)

var _ app.EventOutbox = (*postgres.EventOutbox)(nil)

// eventsEnv is outboxEnv with the event relay's view of the outbox.
type eventsEnv struct {
	*outboxEnv
	events   *postgres.EventOutbox
	accounts atomic.Int64
}

func eventsDB(t *testing.T) *eventsEnv {
	t.Helper()
	e := outboxDB(t)
	return &eventsEnv{outboxEnv: e, events: postgres.NewEventOutbox(e.app, e.uow)}
}

// newAccount creates a pending account with an address of its own and returns its id.
func (e *eventsEnv) newAccount(t *testing.T) uuid.UUID {
	t.Helper()
	na := e.outboxEnv.newAccount("", fmt.Sprintf("a%d@example.org", e.accounts.Add(1)))
	e.create(t, na)
	return na.ID
}

// emit writes one event about the account in a transaction of its own and returns the row id.
func (e *eventsEnv) emit(t *testing.T, accountID uuid.UUID) uuid.UUID {
	t.Helper()
	return e.emitCtx(t.Context(), t, accountID)
}

func (e *eventsEnv) emitCtx(ctx context.Context, t *testing.T, accountID uuid.UUID) uuid.UUID {
	t.Helper()
	if err := e.uow.Do(ctx, func(ctx context.Context) error {
		if err := e.lock(ctx, accountID); err != nil {
			return err
		}
		return e.outbox.Event(ctx, app.EventPasswordChanged, accountID,
			map[string]any{"account_id": accountID, "actor": app.AccountActor(accountID)})
	}); err != nil {
		t.Fatal(err)
	}
	var id uuid.UUID
	if err := e.su.QueryRowContext(ctx, `
		SELECT id FROM outbox WHERE subject = ? AND destination = 'event' ORDER BY account_version DESC LIMIT 1`,
		accountID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// claim claims up to 100 events for lease and returns their row ids in claim order.
func (e *eventsEnv) claim(t *testing.T, lease time.Duration) []app.ClaimedEvent {
	t.Helper()
	c, err := e.events.Claim(t.Context(), 100, lease)
	if err != nil {
		t.Fatal(err)
	}
	return c.Rows
}

func ids(cs []app.ClaimedEvent) []uuid.UUID {
	out := make([]uuid.UUID, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.Row.ID)
	}
	return out
}

func (e *eventsEnv) state(t *testing.T, id uuid.UUID) deliveryState {
	t.Helper()
	return outboxState(t, e.su, id)
}

// TestEventClaimOrder checks I-8: of one account's unpublished events, only the earliest is
// claimable, and the next only once it is published.
func TestEventClaimOrder(t *testing.T) {
	t.Parallel()
	e := eventsDB(t)
	a := e.newAccount(t)
	v1, v2, v3 := e.emit(t, a), e.emit(t, a), e.emit(t, a)

	for i, want := range []uuid.UUID{v1, v2, v3} {
		got := e.claim(t, time.Minute)
		if diff := cmp.Diff([]uuid.UUID{want}, ids(got)); diff != "" {
			t.Fatalf("claim %d (-want +got):\n%s", i+1, diff)
		}
		if again := e.claim(t, time.Minute); len(again) != 0 {
			t.Fatalf("claim while %d is leased = %v, want none", i+1, ids(again))
		}
		if err := e.events.Publish(t.Context(), got[0]); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.claim(t, time.Minute); len(got) != 0 {
		t.Fatalf("claim after all published = %v", ids(got))
	}
}

// TestEventClaimParkedBlocksOnlyItsAccount checks I-8 and T-29: a parked event holds back the
// later events of its account, and nobody else's.
func TestEventClaimParkedBlocksOnlyItsAccount(t *testing.T) {
	t.Parallel()
	e := eventsDB(t)
	a, b := e.newAccount(t), e.newAccount(t)
	a1 := e.emit(t, a)
	e.emit(t, a)
	b1 := e.emit(t, b)
	e.exec(t, "UPDATE outbox SET parked_at = now(), last_error = 'x' WHERE id = ?", a1)

	if diff := cmp.Diff([]uuid.UUID{b1}, ids(e.claim(t, time.Minute))); diff != "" {
		t.Fatalf("claim (-want +got):\n%s", diff)
	}
}

// TestEventClaimLeasedBlocks checks that a leased event is unpublished: neither it nor its
// account's next event is claimable while the lease lasts.
func TestEventClaimLeasedBlocks(t *testing.T) {
	t.Parallel()
	e := eventsDB(t)
	a := e.newAccount(t)
	v1 := e.emit(t, a)
	if diff := cmp.Diff([]uuid.UUID{v1}, ids(e.claim(t, time.Minute))); diff != "" {
		t.Fatalf("claim (-want +got):\n%s", diff)
	}
	e.emit(t, a)
	if got := e.claim(t, time.Minute); len(got) != 0 {
		t.Fatalf("claim while v1 is leased = %v, want none", ids(got))
	}
}

// TestEventClaimRetryBlocks checks that an event waiting out its backoff holds back its
// account's next event.
func TestEventClaimRetryBlocks(t *testing.T) {
	t.Parallel()
	e := eventsDB(t)
	a := e.newAccount(t)
	e.emit(t, a)
	e.emit(t, a)
	got := e.claim(t, time.Minute)
	if len(got) != 1 {
		t.Fatalf("claim = %v, want v1", ids(got))
	}
	if err := e.events.Retry(t.Context(), got[0], time.Hour, "nack"); err != nil {
		t.Fatal(err)
	}
	if again := e.claim(t, time.Minute); len(again) != 0 {
		t.Fatalf("claim while v1 backs off = %v, want none", ids(again))
	}
}

// TestEventClaimConcurrent runs eight claimers over 20 accounts of 10 events each: an account
// never has two events leased at once, no event is claimed twice within its lease, and each
// account's events are published in version order (I-8).
func TestEventClaimConcurrent(t *testing.T) {
	t.Parallel()
	e := eventsDB(t)
	const accounts, perAccount = 20, 10
	want := map[uuid.UUID][]int64{}
	for range accounts {
		a := e.newAccount(t)
		for range perAccount {
			e.emit(t, a)
		}
		var vs []int64
		if err := e.su.NewRaw("SELECT account_version FROM outbox WHERE subject = ? ORDER BY account_version", a).
			Scan(t.Context(), &vs); err != nil {
			t.Fatal(err)
		}
		want[a] = vs
	}

	var (
		mu        sync.Mutex
		inFlight  = map[uuid.UUID]bool{}
		claimed   = map[uuid.UUID]bool{}
		published = map[uuid.UUID][]int64{}
		total     int
	)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	var wg sync.WaitGroup
	var errs []error // under mu
	fail := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		errs = append(errs, err)
		cancel()
	}
	for range 8 {
		wg.Go(func() {
			for ctx.Err() == nil {
				mu.Lock()
				done := total == accounts*perAccount
				mu.Unlock()
				if done {
					return
				}
				c, err := e.events.Claim(ctx, 5, time.Minute)
				if err != nil {
					if ctx.Err() == nil {
						fail(err)
					}
					return
				}
				// Every row of the claim is in flight at once, so two events of one account in one
				// claim are caught as surely as two in different claims.
				mu.Lock()
				for _, r := range c.Rows {
					if inFlight[r.Row.AccountID] {
						errs = append(errs, fmt.Errorf("account %v has two events leased", r.Row.AccountID))
					}
					if claimed[r.Row.ID] {
						errs = append(errs, fmt.Errorf("event %v claimed twice", r.Row.ID))
					}
					inFlight[r.Row.AccountID] = true
					claimed[r.Row.ID] = true
					published[r.Row.AccountID] = append(published[r.Row.AccountID], r.Row.AccountVersion)
					total++
				}
				mu.Unlock()
				for _, r := range c.Rows {
					time.Sleep(time.Millisecond) // the publish, while other claimers run
					// Cleared before the publish commits: until then the account's next event is
					// not claimable.
					mu.Lock()
					inFlight[r.Row.AccountID] = false
					mu.Unlock()
					if err := e.events.Publish(ctx, r); err != nil {
						if ctx.Err() == nil {
							fail(err)
						}
						return
					}
				}
			}
		})
	}
	wg.Wait()
	for _, err := range errs {
		t.Error(err)
	}
	if diff := cmp.Diff(want, published); diff != "" {
		t.Errorf("publish order (-want +got):\n%s", diff)
	}
}

// TestEventLeaseExpiryReclaims checks that an event whose lease ended is claimed again, as the
// same row with the next attempt (SDD R-2).
func TestEventLeaseExpiryReclaims(t *testing.T) {
	t.Parallel()
	e := eventsDB(t)
	a := e.newAccount(t)
	v1 := e.emit(t, a)
	first := e.claim(t, time.Minute)
	e.exec(t, "UPDATE outbox SET next_attempt_at = now() - interval '1 second' WHERE id = ?", v1)
	second := e.claim(t, time.Minute)
	if len(first) != 1 || len(second) != 1 || second[0].Row.ID != v1 ||
		first[0].Attempt != 1 || second[0].Attempt != 2 {
		t.Fatalf("claims = %+v then %+v, want v1 at attempts 1 then 2", first, second)
	}
}

// TestEventOutcomeFenced checks that an outcome is written only while the row is leased to the
// caller: a stale claim writes nothing.
func TestEventOutcomeFenced(t *testing.T) {
	t.Parallel()
	e := eventsDB(t)
	a := e.newAccount(t)
	v1 := e.emit(t, a)
	stale := e.claim(t, time.Minute)[0]
	e.exec(t, "UPDATE outbox SET next_attempt_at = now() - interval '1 second' WHERE id = ?", v1)
	current := e.claim(t, time.Minute)[0]
	before := e.state(t, v1)

	for name, write := range map[string]func() error{
		"publish": func() error { return e.events.Publish(t.Context(), stale) },
		"retry":   func() error { return e.events.Retry(t.Context(), stale, time.Second, "x") },
		"park":    func() error { return e.events.Park(t.Context(), stale, "x") },
		"defer":   func() error { return e.events.Defer(t.Context(), stale, time.Second, "x") },
	} {
		if err := write(); !errors.Is(err, app.ErrClaimLost) {
			t.Errorf("%s with a stale claim = %v, want ErrClaimLost", name, err)
		}
	}
	if after := e.state(t, v1); after != before {
		t.Errorf("row changed by stale writes: %+v -> %+v", before, after)
	}
	if err := e.events.Publish(t.Context(), current); err != nil {
		t.Fatal(err)
	}
	if err := e.events.Publish(t.Context(), current); !errors.Is(err, app.ErrClaimLost) {
		t.Errorf("second publish = %v, want ErrClaimLost", err)
	}
}

// TestEventOutcomes checks what each outcome writes.
func TestEventOutcomes(t *testing.T) {
	t.Parallel()
	e := eventsDB(t)
	tests := []struct {
		name  string
		write func(c app.ClaimedEvent) error
		want  deliveryState
	}{
		{"publish", func(c app.ClaimedEvent) error { return e.events.Publish(t.Context(), c) },
			deliveryState{Attempts: 1, Published: true, DueIn: time.Minute}},
		{"retry", func(c app.ClaimedEvent) error { return e.events.Retry(t.Context(), c, 10*time.Second, "nack") },
			deliveryState{Attempts: 1, LastError: "nack", DueIn: 10 * time.Second}},
		{"park", func(c app.ClaimedEvent) error { return e.events.Park(t.Context(), c, "parked: x") },
			deliveryState{Attempts: 1, Parked: true, LastError: "parked: x", DueIn: time.Minute}},
		// An outage gives the claim's attempt back (TDD-06 §3.1).
		{"defer", func(c app.ClaimedEvent) error {
			return e.events.Defer(t.Context(), c, 10*time.Second, "broker unavailable")
		}, deliveryState{Attempts: 0, LastError: "broker unavailable", DueIn: 10 * time.Second}},
	}
	for _, tc := range tests {
		a := e.newAccount(t)
		id := e.emit(t, a)
		var c app.ClaimedEvent
		for _, r := range e.claim(t, time.Minute) {
			if r.Row.ID == id {
				c = r
			}
		}
		if err := tc.write(c); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := e.state(t, id); got != tc.want {
			t.Errorf("%s: row = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// TestEventClaimIgnoresDeliveries checks that the event claim leaves delivery rows alone.
func TestEventClaimIgnoresDeliveries(t *testing.T) {
	t.Parallel()
	e := eventsDB(t)
	a := e.newAccount(t)
	e.do(t, func(ctx context.Context) error { return e.outbox.Delivery(ctx, a, noticeRequest()) })
	if got := e.claim(t, time.Minute); len(got) != 0 {
		t.Fatalf("claim = %v, want no delivery rows", ids(got))
	}
}

// TestEventRowFields checks the row the claim returns: id, type, subject, version, the writing
// transaction's time, the data as stored and the trace context when there is one.
func TestEventRowFields(t *testing.T) {
	t.Parallel()
	e := eventsDB(t)
	a, b := e.newAccount(t), e.newAccount(t)
	sc := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: trace.TraceID{1, 2, 3}, SpanID: trace.SpanID{4, 5, 6}, TraceFlags: trace.FlagsSampled,
	})
	traced := e.emitCtx(trace.ContextWithSpanContext(t.Context(), sc), t, a)
	plain := e.emit(t, b)

	got := map[uuid.UUID]app.EventRow{}
	for _, c := range e.claim(t, time.Minute) {
		got[c.Row.ID] = c.Row
	}
	for id, account := range map[uuid.UUID]uuid.UUID{traced: a, plain: b} {
		var created time.Time
		var version int64
		if err := e.su.QueryRowContext(t.Context(), "SELECT created_at, account_version FROM outbox WHERE id = ?", id).
			Scan(&created, &version); err != nil {
			t.Fatal(err)
		}
		r := got[id]
		var data map[string]any
		if err := json.Unmarshal(r.Data, &data); err != nil {
			t.Fatalf("data %q: %v", r.Data, err)
		}
		want := app.EventRow{
			ID: id, Type: app.EventPasswordChanged, AccountID: account, AccountVersion: version,
			Time: created.UTC(), Data: r.Data,
		}
		if id == traced {
			want.TraceParent = "00-01020300000000000000000000000000-0405060000000000-01"
		}
		if diff := cmp.Diff(want, r); diff != "" {
			t.Errorf("row (-want +got):\n%s", diff)
		}
		if r.Time.Location() != time.UTC {
			t.Errorf("time %v is not UTC", r.Time)
		}
		wantData := map[string]any{"account_id": account.String(), "actor": map[string]any{"kind": "account", "id": account.String()}}
		if diff := cmp.Diff(wantData, data); diff != "" {
			t.Errorf("data (-want +got):\n%s", diff)
		}
	}
}

// TestEventStats checks the event backlog: the oldest pending event's age and the parked count,
// of events only.
func TestEventStats(t *testing.T) {
	t.Parallel()
	e := eventsDB(t)
	if st, err := e.events.Stats(t.Context()); err != nil || st != (app.OutboxStats{}) {
		t.Fatalf("empty stats = %+v, %v; want zero", st, err)
	}
	pending := e.emit(t, e.newAccount(t))
	parked := e.emit(t, e.newAccount(t))
	e.exec(t, "UPDATE outbox SET created_at = now() - interval '10 seconds' WHERE id = ?", pending)
	e.exec(t, "UPDATE outbox SET created_at = now() - interval '1 hour', parked_at = now() WHERE id = ?", parked)
	// A delivery row is not the event relay's.
	a := e.newAccount(t)
	e.do(t, func(ctx context.Context) error { return e.outbox.Delivery(ctx, a, noticeRequest()) })
	e.exec(t, "UPDATE outbox SET created_at = now() - interval '1 day' WHERE destination = 'delivery'")

	st, err := e.events.Stats(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if st.Parked != 1 || st.OldestAge.Round(time.Second) != 10*time.Second {
		t.Errorf("stats = %+v, want 10s and 1 parked", st)
	}
}

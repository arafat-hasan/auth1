package postgres_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
)

var _ app.ParkedOutbox = (*postgres.ParkedOutbox)(nil)

// parkedEnv is eventsEnv with the operator's view of the outbox.
type parkedEnv struct {
	*eventsEnv
	parked *postgres.ParkedOutbox
}

func parkedDB(t *testing.T) *parkedEnv {
	t.Helper()
	e := eventsDB(t)
	return &parkedEnv{eventsEnv: e, parked: postgres.NewParkedOutbox(e.app)}
}

// park parks the row with a last error, as the relay does.
func (e *parkedEnv) park(t *testing.T, id uuid.UUID) {
	t.Helper()
	e.exec(t, "UPDATE outbox SET attempts = 20, parked_at = now(), last_error = 'parked: attempts exhausted' WHERE id = ?", id)
}

func TestParkedList(t *testing.T) {
	t.Parallel()
	e := parkedDB(t)
	a := e.newAccount(t)
	first, second := e.emit(t, a), e.emit(t, a)
	e.emit(t, e.newAccount(t)) // pending: not listed
	e.park(t, first)
	e.park(t, second)
	e.exec(t, "UPDATE outbox SET parked_at = parked_at - interval '1 minute' WHERE id = ?", first)

	got, err := e.parked.ListParked(t.Context(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != first || got[1].ID != second {
		t.Fatalf("ListParked = %+v, want first then second", got)
	}
	want := app.ParkedRow{ID: first, Destination: "event", Type: app.EventPasswordChanged, Subject: a,
		Attempts: 20, ParkedAt: got[0].ParkedAt, LastError: "parked: attempts exhausted"}
	if diff := cmp.Diff(want, got[0]); diff != "" {
		t.Errorf("row (-want +got):\n%s", diff)
	}
	if got[0].ParkedAt.IsZero() || got[0].ParkedAt.Location() != time.UTC {
		t.Errorf("parked at %v, want a UTC time", got[0].ParkedAt)
	}
	if one, err := e.parked.ListParked(t.Context(), 1); err != nil || len(one) != 1 {
		t.Errorf("ListParked(1) = %v, %v", one, err)
	}
}

// TestParkedRetry checks that a retried row is due again with its attempts reset, so the relay
// claims it.
func TestParkedRetry(t *testing.T) {
	t.Parallel()
	e := parkedDB(t)
	a := e.newAccount(t)
	id := e.emit(t, a)
	e.park(t, id)
	if got := e.claim(t, time.Minute); len(got) != 0 {
		t.Fatalf("claimed a parked row: %v", ids(got))
	}
	row, err := e.parked.Retry(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if row.ID != id || row.Destination != "event" || row.Attempts != 20 {
		t.Errorf("Retry returned %+v, want the row as it was", row)
	}
	got := e.claim(t, time.Minute)
	if len(got) != 1 || got[0].Row.ID != id || got[0].Attempt != 1 {
		t.Fatalf("claim after retry = %+v, want the row at attempt 1", got)
	}
}

// TestParkedSkip checks that a skipped row is published unsent, and no longer holds back its
// account's next event.
func TestParkedSkip(t *testing.T) {
	t.Parallel()
	e := parkedDB(t)
	a := e.newAccount(t)
	id, next := e.emit(t, a), e.emit(t, a)
	e.park(t, id)
	if _, err := e.parked.Skip(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if s := e.state(t, id); !s.Published || !s.Parked || s.LastError != "skipped by operator" {
		t.Errorf("skipped row = %+v", s)
	}
	if got := e.claim(t, time.Minute); len(got) != 1 || got[0].Row.ID != next {
		t.Fatalf("claim after skip = %v, want the next event", ids(got))
	}
}

// TestParkedRefusesNotParked checks that operators act only on parked rows: a pending, leased,
// published or unknown row is ErrNotParked and stays as it was.
func TestParkedRefusesNotParked(t *testing.T) {
	t.Parallel()
	e := parkedDB(t)
	pending := e.emit(t, e.newAccount(t))
	leased := e.emit(t, e.newAccount(t))
	published := e.emit(t, e.newAccount(t))
	e.exec(t, "UPDATE outbox SET published_at = now() WHERE id = ?", published)
	if c := e.claim(t, time.Minute); len(c) != 2 {
		t.Fatalf("claim = %v, want pending and leased", ids(c))
	}
	// Put pending back to unclaimed, as it was.
	e.exec(t, "UPDATE outbox SET attempts = 0, next_attempt_at = now() WHERE id = ?", pending)

	for name, id := range map[string]uuid.UUID{"pending": pending, "leased": leased, "published": published, "unknown": uuid.New()} {
		var before deliveryState
		if name != "unknown" {
			before = e.state(t, id)
		}
		for op, act := range map[string]func() error{
			"retry": func() error { _, err := e.parked.Retry(t.Context(), id); return err },
			"skip":  func() error { _, err := e.parked.Skip(t.Context(), id); return err },
		} {
			if err := act(); !errors.Is(err, app.ErrNotParked) {
				t.Errorf("%s %s = %v, want ErrNotParked", op, name, err)
			}
		}
		if name != "unknown" {
			if after := e.state(t, id); after != before {
				t.Errorf("%s changed: %+v -> %+v", name, before, after)
			}
		}
	}
}

// TestParkedRetryKeepsStaleClaimsFenced checks that an operator's retry, which resets attempts,
// does not let a relay whose lease ran out before the row was parked write an outcome over the
// claim after the retry, though both claims have the same attempt.
func TestParkedRetryKeepsStaleClaimsFenced(t *testing.T) {
	t.Parallel()
	e := parkedDB(t)
	v1 := e.emit(t, e.newAccount(t))
	stale := e.claim(t, 0)[0]
	fresh := e.claim(t, time.Minute)[0]
	if err := e.events.Park(t.Context(), fresh, "parked: x"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.parked.Retry(t.Context(), v1); err != nil {
		t.Fatal(err)
	}
	current := e.claim(t, time.Minute)[0]
	if current.Attempt != stale.Attempt {
		t.Fatalf("attempt after the retry = %d, want %d as the stale claim's", current.Attempt, stale.Attempt)
	}
	before := e.state(t, v1)
	for name, write := range map[string]func() error{
		"publish": func() error { return e.events.Publish(t.Context(), stale) },
		"retry":   func() error { return e.events.Retry(t.Context(), stale, time.Second, "x") },
		"park":    func() error { return e.events.Park(t.Context(), stale, "x") },
		"defer":   func() error { return e.events.Defer(t.Context(), stale, time.Second, "x") },
	} {
		if err := write(); !errors.Is(err, app.ErrClaimLost) {
			t.Errorf("%s with the stale claim = %v, want ErrClaimLost", name, err)
		}
	}
	if after := e.state(t, v1); after != before {
		t.Errorf("row changed by stale writes: %+v -> %+v", before, after)
	}
	if err := e.events.Publish(t.Context(), current); err != nil {
		t.Errorf("publish with the current claim: %v", err)
	}
}

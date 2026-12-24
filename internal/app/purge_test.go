package app_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/arafat-hasan/auth1/internal/app"
)

// purgeCall is one batch asked of the store.
type purgeCall struct {
	kind      string
	olderThan time.Duration
	limit     int
	inTx      bool
}

// fakePurgeStore records the batches; answer, if set, answers one.
type fakePurgeStore struct {
	uow    *fakeUoW
	calls  []purgeCall
	answer func(kind string, limit int) (int, error)
}

func (s *fakePurgeStore) take(kind string, olderThan time.Duration, limit int) (int, error) {
	s.calls = append(s.calls, purgeCall{kind, olderThan, limit, s.uow.inTx})
	if s.answer == nil {
		return 0, nil
	}
	return s.answer(kind, limit)
}

func (s *fakePurgeStore) PurgeExpiredAccounts(_ context.Context, d time.Duration, n int) (int, error) {
	return s.take("accounts", d, n)
}
func (s *fakePurgeStore) PurgeChallenges(_ context.Context, d time.Duration, n int) (int, error) {
	return s.take("challenges", d, n)
}
func (s *fakePurgeStore) PurgeFlows(_ context.Context, d time.Duration, n int) (int, error) {
	return s.take("flows", d, n)
}
func (s *fakePurgeStore) PurgeRevokedSessions(_ context.Context, d time.Duration, n int) (int, error) {
	return s.take("revoked sessions", d, n)
}
func (s *fakePurgeStore) PurgeExpiredSessions(_ context.Context, d time.Duration, n int) (int, error) {
	return s.take("expired sessions", d, n)
}
func (s *fakePurgeStore) PurgeIdempotencyKeys(_ context.Context, d time.Duration, n int) (int, error) {
	return s.take("idempotency keys", d, n)
}
func (s *fakePurgeStore) PurgeClientAssertions(_ context.Context, d time.Duration, n int) (int, error) {
	return s.take("client assertions", d, n)
}
func (s *fakePurgeStore) PurgeOutbox(_ context.Context, d time.Duration, n int) (int, error) {
	return s.take("outbox", d, n)
}
func (s *fakePurgeStore) PurgeThrottles(_ context.Context, d time.Duration, n int) (int, error) {
	return s.take("throttles", d, n)
}
func (s *fakePurgeStore) PurgeSMSBudget(_ context.Context, d time.Duration, n int) (int, error) {
	return s.take("sms budget", d, n)
}

// purgeWindows are all different, so that a window used for the wrong kind shows.
var purgeWindows = app.PurgeWindows{ExpiredRegistrations: 1 * time.Hour, ClosedChallenges: 2 * time.Hour,
	EndedSessions: 3 * time.Hour, IdempotencyKeys: 4 * time.Hour, PublishedOutbox: 5 * time.Hour}

func newFakePurge(t *testing.T, answer func(string, int) (int, error)) (*app.Purge, *fakePurgeStore, *syncBuffer) {
	t.Helper()
	uow, logs := &fakeUoW{}, &syncBuffer{}
	store := &fakePurgeStore{uow: uow, answer: answer}
	p, err := app.NewPurge(uow, store, purgeWindows, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return p, store, logs
}

// TestPurgeRunsEveryKind checks the kinds, their order, their windows and that each batch is a
// transaction.
func TestPurgeRunsEveryKind(t *testing.T) {
	t.Parallel()
	p, store, logs := newFakePurge(t, func(kind string, _ int) (int, error) {
		if kind == "outbox" {
			return 7, nil
		}
		return 0, nil
	})
	if err := p.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	day := 24 * time.Hour
	want := []purgeCall{
		{"accounts", 1 * time.Hour, 100, true},
		{"challenges", 2 * time.Hour, 500, true},
		{"flows", 2 * time.Hour, 500, true},
		{"revoked sessions", 3 * time.Hour, 100, true},
		{"expired sessions", 3 * time.Hour, 100, true},
		{"idempotency keys", 4 * time.Hour, 500, true},
		{"client assertions", 0, 500, true},
		{"outbox", 5 * time.Hour, 500, true},
		{"throttles", 90 * day, 500, true},
		{"sms budget", 30 * day, 500, true},
	}
	if diff := cmp.Diff(want, store.calls, cmp.AllowUnexported(purgeCall{})); diff != "" {
		t.Errorf("batches (-want +got):\n%s", diff)
	}
	if got := logs.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "kind=outbox") || !strings.Contains(got, "count=7") {
		t.Errorf("logs %q, want one line with the outbox's 7 rows", got)
	}
}

// TestPurgeDrains checks that a kind repeats until a batch comes back short.
func TestPurgeDrains(t *testing.T) {
	t.Parallel()
	left := 1200
	p, store, logs := newFakePurge(t, func(kind string, limit int) (int, error) {
		if kind != "outbox" {
			return 0, nil
		}
		n := min(limit, left)
		left -= n
		return n, nil
	})
	if err := p.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if left != 0 || len(store.calls) != 9+3 {
		t.Errorf("%d rows left after %d batches, want 0 after 12", left, len(store.calls))
	}
	if !strings.Contains(logs.String(), "count=1200") {
		t.Errorf("logs %q, want the total", logs.String())
	}
}

// TestPurgeFailureDoesNotStopOthers checks that a kind that fails fails the run, says so with its
// name, and leaves the others running; what it had taken is still logged.
func TestPurgeFailureDoesNotStopOthers(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	flows := 0
	p, store, logs := newFakePurge(t, func(kind string, limit int) (int, error) {
		if kind != "flows" {
			return 0, nil
		}
		if flows++; flows == 1 {
			return limit, nil
		}
		return 0, boom
	})
	if err := p.Run(t.Context()); !errors.Is(err, boom) || !strings.Contains(err.Error(), "flows") {
		t.Errorf("Run = %v, want the flows' failure", err)
	}
	if last := store.calls[len(store.calls)-1].kind; last != "sms budget" {
		t.Errorf("the run ended at %s, want every kind", last)
	}
	if !strings.Contains(logs.String(), "count=500") {
		t.Errorf("logs %q, want the 500 flows already purged", logs.String())
	}
}

// TestPurgeLogsFailureBeforeCancel checks that a kind's failure is logged when it happens: a run
// cancelled afterwards returns an error that the scheduler does not log.
func TestPurgeLogsFailureBeforeCancel(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	p, _, logs := newFakePurge(t, func(kind string, _ int) (int, error) {
		switch kind {
		case "accounts":
			return 0, errors.New("boom")
		case "outbox":
			cancel()
			return 0, ctx.Err()
		}
		return 0, nil
	})
	if err := p.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Run = %v, want context.Canceled", err)
	}
	got := logs.String()
	if strings.Count(got, "level=ERROR") != 1 || !strings.Contains(got, "kind=accounts") || !strings.Contains(got, "error=boom") {
		t.Errorf("logs %q, want the accounts' failure alone", got)
	}
}

// TestPurgeStopsBetweenBatches checks that a run whose context ends, as it does when the lead is
// lost, takes no other batch and is no success.
func TestPurgeStopsBetweenBatches(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	p, store, _ := newFakePurge(t, func(_ string, limit int) (int, error) {
		cancel()
		return limit, nil
	})
	if err := p.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Run = %v, want context.Canceled", err)
	}
	if len(store.calls) != 1 {
		t.Errorf("%d batches, want 1", len(store.calls))
	}
}

func TestNewPurgeRefuses(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	uow := &fakeUoW{}
	store := &fakePurgeStore{uow: uow}
	if _, err := app.NewPurge(nil, store, purgeWindows, log); err == nil {
		t.Error("no unit of work: NewPurge succeeded")
	}
	if _, err := app.NewPurge(uow, nil, purgeWindows, log); err == nil {
		t.Error("no store: NewPurge succeeded")
	}
	if _, err := app.NewPurge(uow, store, purgeWindows, nil); err == nil {
		t.Error("no logger: NewPurge succeeded")
	}
	for name, zero := range map[string]func(*app.PurgeWindows){
		"expired registrations": func(w *app.PurgeWindows) { w.ExpiredRegistrations = 0 },
		"closed challenges":     func(w *app.PurgeWindows) { w.ClosedChallenges = 0 },
		"ended sessions":        func(w *app.PurgeWindows) { w.EndedSessions = 0 },
		"idempotency keys":      func(w *app.PurgeWindows) { w.IdempotencyKeys = 0 },
		"published outbox":      func(w *app.PurgeWindows) { w.PublishedOutbox = -1 },
	} {
		w := purgeWindows
		zero(&w)
		if _, err := app.NewPurge(uow, store, w, log); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v, want it refused by name", name, err)
		}
	}
}

package app_test

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
)

var _ app.DetailStore = (*postgres.Retention)(nil)

// fakeDetails has rows to clear and records the batches; auditErr fails the audit's.
type fakeDetails struct {
	audit, agents int
	auditErr      error
	calls         []string
	onCall        func()
}

func (f *fakeDetails) take(kind string, left *int, olderThan time.Duration, limit int) (int, error) {
	f.calls = append(f.calls, kind+" "+olderThan.String())
	if f.onCall != nil {
		f.onCall()
	}
	n := min(*left, limit)
	*left -= n
	return n, nil
}

func (f *fakeDetails) ClearAuditDetails(_ context.Context, d time.Duration, limit int) (int, error) {
	n, _ := f.take("audit", &f.audit, d, limit)
	return n, f.auditErr
}

func (f *fakeDetails) ClearSessionUserAgents(_ context.Context, d time.Duration, limit int) (int, error) {
	return f.take("agents", &f.agents, d, limit)
}

func TestDetailClearing(t *testing.T) {
	t.Parallel()
	const window = 90 * 24 * time.Hour
	boom := errors.New("boom")
	newJob := func(store app.DetailStore) (*app.DetailClearing, *syncBuffer) {
		logs := &syncBuffer{}
		j, err := app.NewDetailClearing(&fakeUoW{}, store, window, slog.New(slog.NewTextHandler(logs, nil)))
		if err != nil {
			t.Fatal(err)
		}
		return j, logs
	}

	store := &fakeDetails{audit: 1001, agents: 3}
	j, logs := newJob(store)
	if err := j.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"audit 2160h0m0s", "audit 2160h0m0s", "audit 2160h0m0s", "agents 2160h0m0s"}; !slices.Equal(store.calls, want) {
		t.Errorf("batches %q, want %q", store.calls, want)
	}
	if got := logs.String(); !strings.Contains(got, "count=1001") || !strings.Contains(got, "count=3") {
		t.Errorf("logs %q, want both counts", got)
	}

	store = &fakeDetails{agents: 1, auditErr: boom}
	j, _ = newJob(store)
	if err := j.Run(t.Context()); !errors.Is(err, boom) || store.agents != 0 {
		t.Errorf("a failed audit clearing: Run = %v, %d agents left; want the failure and none", err, store.agents)
	}

	ctx, cancel := context.WithCancel(t.Context())
	store = &fakeDetails{audit: 5000, onCall: cancel}
	j, _ = newJob(store)
	if err := j.Run(ctx); !errors.Is(err, context.Canceled) || len(store.calls) != 1 {
		t.Errorf("cancelled: Run = %v after %d batches, want context.Canceled after 1", err, len(store.calls))
	}

	log := slog.New(slog.DiscardHandler)
	for name, build := range map[string]func() (*app.DetailClearing, error){
		"no unit of work": func() (*app.DetailClearing, error) { return app.NewDetailClearing(nil, store, window, log) },
		"no store":        func() (*app.DetailClearing, error) { return app.NewDetailClearing(&fakeUoW{}, nil, window, log) },
		"no window":       func() (*app.DetailClearing, error) { return app.NewDetailClearing(&fakeUoW{}, store, 0, log) },
		"no logger":       func() (*app.DetailClearing, error) { return app.NewDetailClearing(&fakeUoW{}, store, window, nil) },
	} {
		if _, err := build(); err == nil {
			t.Errorf("%s: NewDetailClearing succeeded", name)
		}
	}
}

package app_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
)

var _ app.PartitionStore = (*postgres.Retention)(nil)

// fakePartitions creates what is missing up to the months asked for.
type fakePartitions struct {
	have, asked int
	err         error
}

func (f *fakePartitions) CreateAuditPartitions(_ context.Context, months int) (int, error) {
	f.asked = months
	if f.err != nil {
		return 0, f.err
	}
	n := max(0, months-f.have)
	f.have += n
	return n, nil
}

func TestAuditPartitions(t *testing.T) {
	t.Parallel()
	logs := &syncBuffer{}
	store := &fakePartitions{have: 1}
	j, err := app.NewAuditPartitions(&fakeUoW{}, store, slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := j.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if store.asked != 2 {
		t.Errorf("asked for %d months ahead, want 2", store.asked)
	}
	if got := logs.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "count=1") {
		t.Errorf("logs %q, want one line for the one partition created", got)
	}
	store.err = errors.New("boom")
	if err := j.Run(t.Context()); !errors.Is(err, store.err) {
		t.Errorf("Run = %v, want the store's error", err)
	}

	log := slog.New(slog.DiscardHandler)
	if _, err := app.NewAuditPartitions(nil, store, log); err == nil {
		t.Error("no unit of work: NewAuditPartitions succeeded")
	}
	if _, err := app.NewAuditPartitions(&fakeUoW{}, nil, log); err == nil {
		t.Error("no store: NewAuditPartitions succeeded")
	}
	if _, err := app.NewAuditPartitions(&fakeUoW{}, store, nil); err == nil {
		t.Error("no logger: NewAuditPartitions succeeded")
	}
}

package postgres_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
)

// failFactor counts one failure in a transaction of its own that takes no account lock, as a
// wrong second-factor code does (TDD-07 §3).
func (e *accountsEnv) failFactor(t *testing.T, id uuid.UUID) (n int) {
	t.Helper()
	e.do(t, func(ctx context.Context) error {
		var err error
		n, err = e.repo.FailFactor(ctx, id, time.Hour)
		return err
	})
	return n
}

// accountVersion returns the account's version, read as superuser.
func (e *accountsEnv) accountVersion(t *testing.T, id uuid.UUID) int64 {
	t.Helper()
	var v int64
	if err := e.su.QueryRowContext(t.Context(), "SELECT version FROM accounts WHERE id = ?", id).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestFailFactor(t *testing.T) {
	t.Parallel()
	e := accountsDB(t)
	a := e.newAccount("", "factor@example.org")
	e.create(t, a)
	before := e.accountVersion(t, a.ID)
	if n := e.failFactor(t, a.ID); n != 1 {
		t.Errorf("first failure: %d", n)
	}
	if n := e.failFactor(t, a.ID); n != 2 {
		t.Errorf("second failure: %d", n)
	}
	got, err := e.repo.Get(t.Context(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.FactorFailures != 2 || got.FactorFailuresSince == nil || time.Since(*got.FactorFailuresSince) > time.Minute {
		t.Errorf("stored: %d since %v", got.FactorFailures, got.FactorFailuresSince)
	}

	// A window that has ended starts again at 1, from now.
	e.exec(t, "UPDATE accounts SET factor_failures_since = now() - interval '61 minutes' WHERE id = ?", a.ID)
	if n := e.failFactor(t, a.ID); n != 1 {
		t.Errorf("after the window: %d", n)
	}
	if got, _ := e.repo.Get(t.Context(), a.ID); time.Since(*got.FactorFailuresSince) > time.Minute {
		t.Errorf("window not restarted: %v", got.FactorFailuresSince)
	}

	// The counter is not the account's version (TDD-01 §4.2).
	if v := e.accountVersion(t, a.ID); v != before {
		t.Errorf("version moved from %d to %d", before, v)
	}
	if _, err := e.repo.FailFactor(t.Context(), a.ID, time.Hour); !errors.Is(err, postgres.ErrNoTransaction) {
		t.Errorf("outside a transaction: %v, want ErrNoTransaction", err)
	}
}

// TestFailFactorConcurrent: failures counted at once, each without the account lock, are all
// counted (L-11 is exact).
func TestFailFactorConcurrent(t *testing.T) {
	t.Parallel()
	e := accountsDB(t)
	a := e.newAccount("", "factor@example.org")
	e.create(t, a)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		seen = map[int]bool{}
	)
	for range 10 {
		wg.Go(func() {
			err := e.uow.Do(t.Context(), func(ctx context.Context) error {
				n, err := e.repo.FailFactor(ctx, a.ID, time.Hour)
				mu.Lock()
				seen[n] = true
				mu.Unlock()
				return err
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(seen) != 10 || !seen[1] || !seen[10] {
		t.Errorf("counts seen %v, want 1…10 once each", seen)
	}
	if got, _ := e.repo.Get(t.Context(), a.ID); got.FactorFailures != 10 {
		t.Errorf("stored %d, want 10", got.FactorFailures)
	}
}

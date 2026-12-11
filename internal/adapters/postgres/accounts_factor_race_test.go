package postgres_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
)

// race runs fn n times at once, each in its own transaction, and returns how many reported true.
func (e *accountsEnv) race(t *testing.T, n int, fn func(ctx context.Context) (bool, error)) int {
	t.Helper()
	var (
		wg       sync.WaitGroup
		accepted atomic.Int32
		start    = make(chan struct{})
	)
	for range n {
		wg.Go(func() {
			<-start
			err := e.uow.Do(t.Context(), func(ctx context.Context) error {
				ok, err := fn(ctx)
				if ok {
					accepted.Add(1)
				}
				return err
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	wg.Wait()
	return int(accepted.Load())
}

// TestAcceptTOTPStepConcurrent checks I-19 under concurrency: of ten transactions accepting one
// step, exactly one succeeds.
func TestAcceptTOTPStepConcurrent(t *testing.T) {
	t.Parallel()
	e := accountsDB(t)
	na := e.confirmedTOTP(t, 100)
	n := e.race(t, 10, func(ctx context.Context) (bool, error) {
		return e.repo.AcceptTOTPStep(ctx, na.ID, 101)
	})
	if n != 1 {
		t.Errorf("step accepted %d times, want 1", n)
	}
}

// TestUseRecoveryCodeConcurrent checks I-18 under concurrency: of ten transactions using one
// recovery code, exactly one succeeds.
func TestUseRecoveryCodeConcurrent(t *testing.T) {
	t.Parallel()
	e := accountsDB(t)
	na := e.newAccount("", "ada@example.org")
	e.create(t, na)
	codes := e.codes(3, "mac-")
	e.replaceCodes(t, na.ID, codes)
	n := e.race(t, 10, func(ctx context.Context) (bool, error) {
		return e.repo.UseRecoveryCode(ctx, na.ID, codes[0].MAC)
	})
	if n != 1 {
		t.Errorf("code used %d times, want 1", n)
	}
	if got := e.unused(t, na.ID); got != 2 {
		t.Errorf("unused = %d, want 2", got)
	}
}

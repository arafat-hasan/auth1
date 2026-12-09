package postgres_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// failAttempt counts one second-factor attempt on f, as found by its handle, in a transaction of
// its own that takes no lock first.
func (e *flowsEnv) failAttempt(t *testing.T, f flow.NewFlow, maxAttempts int) (attempts int, closed, ok bool) {
	t.Helper()
	found := flow.Flow{ID: f.ID, AccountID: f.AccountID, HandleHash: f.HandleHash}
	e.do(t, func(ctx context.Context) error {
		var err error
		attempts, closed, ok, err = e.flows.FailAttempt(ctx, found, maxAttempts)
		return err
	})
	return attempts, closed, ok
}

// attemptFlow opens a TOTP-replacement flow holding a pending secret, with one open challenge, so
// closing it has secrets to erase.
func (e *flowsEnv) attemptFlow(t *testing.T, name string) flow.NewFlow {
	t.Helper()
	acc := e.flowAccount(t)
	f := e.newFlow(acc, flow.KindTOTPReplacement, handle(name))
	f.PendingSecret = []byte("pending-totp-secret-")
	e.open(t, f)
	idID, value := e.identifierOf(t, acc)
	e.openChallenges(t, f, e.otpChallenge(f.ID, idID, value, "123456"))
	return f
}

// flowAttempts reads the flow's attempts as superuser.
func (e *flowsEnv) flowAttempts(t *testing.T, f flow.NewFlow) int {
	t.Helper()
	var n int
	if err := e.su.QueryRowContext(t.Context(), "SELECT attempts FROM flows WHERE id = ?", f.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestFailAttempt checks L-10: attempts count up to max, and the attempt that reaches it closes
// the flow as "attempts", erasing its pending secret and closing its challenges with theirs (I-5),
// without the account lock or a version move.
func TestFailAttempt(t *testing.T) {
	t.Parallel()
	e := flowsDB(t)
	f := e.attemptFlow(t, "a")
	before := e.version(t, f.AccountID)
	for i := 1; i < 3; i++ {
		if n, closed, ok := e.failAttempt(t, f, 3); n != i || closed || !ok {
			t.Fatalf("attempt %d: %d, closed %v, ok %v", i, n, closed, ok)
		}
		if _, _, _, pending := e.flowCols(t, f.ID); pending == nil {
			t.Fatalf("attempt %d erased the pending secret of an open flow", i)
		}
	}
	if n, closed, ok := e.failAttempt(t, f, 3); n != 3 || !closed || !ok {
		t.Fatalf("last attempt: %d, closed %v, ok %v; want 3, true, true", n, closed, ok)
	}
	cancelled, completed, reason, pending := e.flowCols(t, f.ID)
	if !cancelled || completed || reason != string(flow.CloseAttempts) || pending != nil {
		t.Errorf("flow: cancelled %v completed %v reason %q pending %v", cancelled, completed, reason, pending != nil)
	}
	if open, secrets := e.openSecrets(t, f.ID); open != 0 || secrets != 0 {
		t.Errorf("challenges: %d open, %d with a secret", open, secrets)
	}
	if _, err := e.flows.Find(t.Context(), f.ID, f.HandleHash); err == nil {
		t.Error("closed flow still found")
	}
	if v := e.version(t, f.AccountID); v != before {
		t.Errorf("version moved from %d to %d", before, v)
	}

	// A closed flow counts nothing more.
	if n, closed, ok := e.failAttempt(t, f, 3); ok || closed || n != 0 {
		t.Errorf("closed flow: %d, closed %v, ok %v", n, closed, ok)
	}
	if n := e.flowAttempts(t, f); n != 3 {
		t.Errorf("stored attempts %d, want 3", n)
	}
}

// TestFailAttemptRefused: an expired flow, one under another handle or of another account counts
// nothing; and it needs a transaction.
func TestFailAttemptRefused(t *testing.T) {
	t.Parallel()
	e := flowsDB(t)

	expired := e.attemptFlow(t, "expired")
	e.expire(t, expired.ID, 1)
	if _, _, ok := e.failAttempt(t, expired, 5); ok {
		t.Error("expired flow counted")
	}

	f := e.attemptFlow(t, "b")
	other := f
	other.HandleHash = handle("other")
	if _, _, ok := e.failAttempt(t, other, 5); ok {
		t.Error("flow under another handle counted")
	}
	other = f
	other.AccountID = e.flowAccount(t)
	if _, _, ok := e.failAttempt(t, other, 5); ok {
		t.Error("flow of another account counted")
	}
	if n := e.flowAttempts(t, f); n != 0 {
		t.Errorf("stored attempts %d, want 0", n)
	}

	found := flow.Flow{ID: f.ID, AccountID: f.AccountID, HandleHash: f.HandleHash}
	if _, _, _, err := e.flows.FailAttempt(t.Context(), found, 5); !errors.Is(err, postgres.ErrNoTransaction) {
		t.Errorf("outside a transaction: %v, want ErrNoTransaction", err)
	}
}

// TestFailAttemptConcurrent checks L-10 under concurrency: of ten wrong codes at once on a flow
// allowing five, exactly five count and exactly one closes it.
func TestFailAttemptConcurrent(t *testing.T) {
	t.Parallel()
	e := flowsDB(t)
	f := e.attemptFlow(t, "a")
	found := flow.Flow{ID: f.ID, AccountID: f.AccountID, HandleHash: f.HandleHash}
	var (
		wg               sync.WaitGroup
		mu               sync.Mutex
		counted, closing int
		start            = make(chan struct{})
	)
	for range 10 {
		wg.Go(func() {
			<-start
			err := e.uow.Do(t.Context(), func(ctx context.Context) error {
				_, closed, ok, err := e.flows.FailAttempt(ctx, found, 5)
				mu.Lock()
				defer mu.Unlock()
				if ok {
					counted++
				}
				if closed {
					closing++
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
	if counted != 5 || closing != 1 {
		t.Errorf("counted %d, closing %d; want 5, 1", counted, closing)
	}
	if n := e.flowAttempts(t, f); n != 5 {
		t.Errorf("stored attempts %d, want 5", n)
	}
}

// TestFailAttemptAfterFailFactor: a wrong code's failure transaction, FailFactor then
// FailAttempt, takes the account row before the flow row, as a verifying transaction does, so the
// two never deadlock.
func TestFailAttemptAfterFailFactor(t *testing.T) {
	t.Parallel()
	e := flowsDB(t)
	f := e.attemptFlow(t, "a")
	found := flow.Flow{ID: f.ID, AccountID: f.AccountID, HandleHash: f.HandleHash}
	var wg sync.WaitGroup
	for i := range 10 {
		wg.Go(func() {
			var err error
			if i%2 == 0 {
				err = e.uow.Do(t.Context(), func(ctx context.Context) error {
					if _, err := e.repo.FailFactor(ctx, f.AccountID, time.Hour); err != nil {
						return err
					}
					_, _, _, err := e.flows.FailAttempt(ctx, found, 100)
					return err
				})
			} else {
				err = e.uow.Do(t.Context(), func(ctx context.Context) error {
					if _, err := e.repo.GetForUpdate(ctx, f.AccountID); err != nil {
						return err
					}
					_, err := e.flows.LockFlow(ctx, found)
					return err
				})
			}
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := e.flowAttempts(t, f); n != 5 {
		t.Errorf("stored attempts %d, want 5", n)
	}
}

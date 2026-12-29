package postgres_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
)

var _ app.SMSBudget = (*postgres.SMSBudget)(nil)

// take takes n messages in a transaction of its own.
func (e *accountsEnv) take(t *testing.T, b *postgres.SMSBudget, n int) app.SMSGrant {
	t.Helper()
	var g app.SMSGrant
	if err := e.uow.Do(t.Context(), func(ctx context.Context) (err error) {
		g, err = b.Take(ctx, n)
		return err
	}); err != nil {
		t.Fatalf("Take(%d): %v", n, err)
	}
	return g
}

// smsSent is the hour's counter, 0 without a row.
func (e *accountsEnv) smsSent(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.su.QueryRowContext(t.Context(),
		"SELECT coalesce(sum(sent), 0) FROM sms_budget WHERE hour = date_trunc('hour', now(), 'UTC')").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func checkReset(t *testing.T, d time.Duration) {
	t.Helper()
	if d <= 0 || d > time.Hour {
		t.Errorf("Reset = %v; want within the hour", d)
	}
}

// TestSMSBudgetTake: a grant is all that was asked, what is left, then nothing, and the counter
// never passes the limit.
func TestSMSBudgetTake(t *testing.T) {
	t.Parallel()
	e := accountsDB(t)
	b := postgres.NewSMSBudget(e.app, 5)
	for _, tt := range []struct{ ask, granted, sent int }{{3, 3, 3}, {3, 2, 5}, {1, 0, 5}, {2, 0, 5}} {
		g := e.take(t, b, tt.ask)
		if g.Granted != tt.granted {
			t.Errorf("Take(%d) granted %d; want %d", tt.ask, g.Granted, tt.granted)
		}
		checkReset(t, g.Reset)
		if n := e.smsSent(t); n != tt.sent {
			t.Errorf("after Take(%d) the hour counts %d; want %d", tt.ask, n, tt.sent)
		}
	}
	// The first taker of an hour is bound by the limit too.
	if _, err := e.su.ExecContext(t.Context(), "DELETE FROM sms_budget"); err != nil {
		t.Fatal(err)
	}
	if g := e.take(t, b, 9); g.Granted != 5 {
		t.Errorf("the first Take(9) granted %d; want 5", g.Granted)
	}
	// A limit lowered below what was sent grants nothing and takes nothing back.
	if g := e.take(t, postgres.NewSMSBudget(e.app, 2), 1); g.Granted != 0 {
		t.Errorf("over a lowered limit Take granted %d; want 0", g.Granted)
	}
	if n := e.smsSent(t); n != 5 {
		t.Errorf("a lowered limit changed the count to %d; want 5", n)
	}
	// No budget grants nothing.
	if _, err := e.su.ExecContext(t.Context(), "DELETE FROM sms_budget"); err != nil {
		t.Fatal(err)
	}
	if g := e.take(t, postgres.NewSMSBudget(e.app, 0), 1); g.Granted != 0 {
		t.Errorf("a budget of 0 granted %d", g.Granted)
	}
}

// TestSMSBudgetConcurrent: takers at once, through two repositories as on two replicas, are
// granted exactly the limit (I-21's rule for the whole deployment).
func TestSMSBudgetConcurrent(t *testing.T) {
	t.Parallel()
	e := accountsDB(t)
	const limit, takers = 7, 24
	replicas := []*postgres.SMSBudget{postgres.NewSMSBudget(e.app, limit), postgres.NewSMSBudget(e.app, limit)}
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		granted int
	)
	for i := range takers {
		wg.Go(func() {
			err := e.uow.Do(context.WithoutCancel(t.Context()), func(ctx context.Context) error {
				g, err := replicas[i%2].Take(ctx, 1)
				mu.Lock()
				defer mu.Unlock()
				granted += g.Granted
				return err
			})
			if err != nil {
				t.Errorf("Take: %v", err)
			}
		})
	}
	wg.Wait()
	if granted != limit || e.smsSent(t) != limit {
		t.Errorf("granted %d, counted %d; want %d", granted, e.smsSent(t), limit)
	}
}

// TestSMSBudgetRollback: a transaction that rolls back gives its messages back.
func TestSMSBudgetRollback(t *testing.T) {
	t.Parallel()
	e := accountsDB(t)
	b := postgres.NewSMSBudget(e.app, 1)
	err := e.uow.Do(t.Context(), func(ctx context.Context) error {
		if g, err := b.Take(ctx, 1); err != nil || g.Granted != 1 {
			t.Errorf("Take = %+v, %v; want 1 granted", g, err)
		}
		return errSentinel
	})
	if !errors.Is(err, errSentinel) {
		t.Fatal(err)
	}
	if g := e.take(t, b, 1); g.Granted != 1 {
		t.Error("the message of a rolled-back transaction was not given back")
	}
}

// TestSMSBudgetLeft: Left follows the takes, never goes below 0, waits for nobody, and an earlier
// hour's sends do not count.
func TestSMSBudgetLeft(t *testing.T) {
	t.Parallel()
	e := accountsDB(t)
	b := postgres.NewSMSBudget(e.app, 3)
	left := func(b *postgres.SMSBudget) int {
		t.Helper()
		l, err := b.Left(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		checkReset(t, l.Reset)
		return l.Left
	}
	if n := left(b); n != 3 {
		t.Errorf("Left = %d before any send; want 3", n)
	}
	e.take(t, b, 2)
	if n := left(b); n != 1 {
		t.Errorf("Left = %d after 2 of 3; want 1", n)
	}
	if n := left(postgres.NewSMSBudget(e.app, 1)); n != 0 {
		t.Errorf("Left = %d over a lowered limit; want 0", n)
	}
	if err := e.uow.Do(t.Context(), func(ctx context.Context) error {
		if _, err := b.Take(ctx, 1); err != nil {
			return err
		}
		if n := left(b); n != 1 { // outside the transaction, which holds the row
			t.Errorf("Left = %d while a take is uncommitted; want 1", n)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.su.ExecContext(t.Context(), "UPDATE sms_budget SET hour = hour - interval '1 hour'"); err != nil {
		t.Fatal(err)
	}
	if n := left(b); n != 3 {
		t.Errorf("Left = %d in a new hour; want 3", n)
	}
	if g := e.take(t, b, 3); g.Granted != 3 {
		t.Errorf("a new hour granted %d; want 3", g.Granted)
	}
}

// TestSMSBudgetLockOrder: Take needs a transaction, and is its last lock (G-5): after it, a
// transaction may lock no account and no address.
func TestSMSBudgetLockOrder(t *testing.T) {
	t.Parallel()
	e := flowsDB(t)
	b := postgres.NewSMSBudget(e.app, 3)
	if _, err := b.Take(t.Context(), 1); !errors.Is(err, postgres.ErrNoTransaction) {
		t.Errorf("Take outside a transaction = %v; want ErrNoTransaction", err)
	}
	a := e.newAccount("", "order@example.com")
	e.create(t, a)
	if err := e.uow.Do(t.Context(), func(ctx context.Context) error {
		if _, err := b.Take(ctx, 1); err != nil {
			return err
		}
		if _, err := e.repo.GetForUpdate(ctx, a.ID); !errors.Is(err, postgres.ErrLockOrder) {
			t.Errorf("GetForUpdate after Take = %v; want ErrLockOrder", err)
		}
		if _, err := e.flows.SendCounts(ctx, "email", "order@example.com", defaultWindows); !errors.Is(err, postgres.ErrLockOrder) {
			t.Errorf("SendCounts after Take = %v; want ErrLockOrder", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Rolling back to a savepoint gives the budget's lock up, and with it the rule.
	if err := e.uow.Do(t.Context(), func(ctx context.Context) error {
		_ = e.uow.Savepoint(ctx, func(ctx context.Context) error {
			if _, err := b.Take(ctx, 1); err != nil {
				t.Error(err)
			}
			return errSentinel
		})
		_, err := e.repo.GetForUpdate(ctx, a.ID)
		return err
	}); err != nil {
		t.Errorf("GetForUpdate after a take was rolled back: %v", err)
	}
}

package postgres_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

var _ app.Flows = (*postgres.Flows)(nil)

// defaultWindows are L-7's defaults: 1 send per 60 s, 5 per hour.
var defaultWindows = app.SendWindows{Short: time.Minute, Long: time.Hour}

// sharedEmail opens n pending accounts that hold one email, unverified, each with a registration
// flow and a challenge to it.
func (e *flowsEnv) sharedEmail(t *testing.T, n int, email string) ([]flow.NewFlow, []flow.NewChallengeRecord) {
	t.Helper()
	var (
		fs []flow.NewFlow
		cs []flow.NewChallengeRecord
	)
	for range n {
		a := e.newAccount("", email)
		e.create(t, a)
		f := e.newFlow(a.ID, flow.KindRegistration, handle(fmt.Sprintf("%s %s", email, a.ID)))
		e.open(t, f)
		c := e.otpChallenge(f.ID, a.Identifiers[0].ID, email, "123456")
		e.openChallenges(t, f, c)
		fs, cs = append(fs, f), append(cs, c)
	}
	return fs, cs
}

// trySend checks the limits for the email in f's transaction and records a send of c when they
// allow it (1 per short window, 5 per long one). It reports whether it sent.
func (e *flowsEnv) trySend(t *testing.T, f flow.NewFlow, c flow.NewChallengeRecord, email string) bool {
	t.Helper()
	return e.trySendAfter(t, f, c, email, func() {})
}

// trySendAfter is trySend, calling counted between the check and the send.
func (e *flowsEnv) trySendAfter(t *testing.T, f flow.NewFlow, c flow.NewChallengeRecord, email string, counted func()) bool {
	t.Helper()
	sent := false
	err := e.withChallenges(t, f, func(ctx context.Context, _ []flow.ChallengeRecord) error {
		n, err := e.flows.SendCounts(ctx, "email", email, defaultWindows)
		counted()
		if err != nil || n.Short >= 1 || n.Long >= 5 {
			return err
		}
		_, err = e.flows.RecordSend(ctx, c.ID)
		sent = err == nil
		return err
	})
	if err != nil {
		t.Error(err)
	}
	return sent
}

// ago moves every send, and the challenges' last_sent_at, back by d.
func (e *flowsEnv) ago(t *testing.T, d time.Duration) {
	t.Helper()
	e.exec(t, "UPDATE challenges SET last_sent_at = last_sent_at - make_interval(secs => ?) WHERE last_sent_at IS NOT NULL", d.Seconds())
	e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - make_interval(secs => ?)", d.Seconds())
}

// sendAt records a send of c, made d ago, as RecordSend would.
func (e *flowsEnv) sendAt(t *testing.T, c flow.NewChallengeRecord, d time.Duration) {
	t.Helper()
	e.exec(t, `
		WITH c AS (
			UPDATE challenges SET sends = sends + 1, last_sent_at = greatest(last_sent_at, now() - make_interval(secs => ?))
			WHERE id = ? RETURNING id, sends, target_bidx)
		INSERT INTO challenge_sends (challenge_id, send, target_bidx, sent_at)
		SELECT id, sends, target_bidx, now() - make_interval(secs => ?) FROM c`, d.Seconds(), c.ID, d.Seconds())
}

// totalSends returns the sends of every challenge to the email's blind index.
func (e *flowsEnv) totalSends(t *testing.T, email string) (total, challenges int) {
	t.Helper()
	bidx, err := e.bidx.Compute("email", []byte(email))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.su.QueryRowContext(t.Context(),
		"SELECT coalesce(sum(sends), 0), count(*) FILTER (WHERE sends > 0) FROM challenges WHERE target_bidx = ?",
		bidx).Scan(&total, &challenges); err != nil {
		t.Fatal(err)
	}
	return total, challenges
}

// TestT20SharedSendBudget checks T-20 at the repository: ten pending accounts with one email
// share one send budget (I-21).
func TestT20SharedSendBudget(t *testing.T) {
	t.Parallel()
	e := flowsDB(t)
	const email = "shared@example.org"
	fs, cs := e.sharedEmail(t, 10, email)

	// One send per minute across all ten.
	sent := 0
	for i := range fs {
		if e.trySend(t, fs[i], cs[i], email) {
			sent++
		}
	}
	if sent != 1 {
		t.Fatalf("first minute: %d sends, want 1", sent)
	}
	// Each later minute, a different account tries first; five sends an hour in all.
	for round := 1; round <= 6; round++ {
		e.ago(t, 2*time.Minute)
		for k := range fs {
			i := (round + k) % len(fs)
			e.trySend(t, fs[i], cs[i], email)
		}
	}
	if total, challenges := e.totalSends(t, email); total != 5 || challenges < 2 {
		t.Errorf("sends %d over %d challenges, want 5 over several", total, challenges)
	}
}

// TestSendCountsConcurrent checks that a check and a send to one address, made in parallel by
// different accounts, are exact: one send passes a one-per-window limit. Each transaction waits
// after its check for the others to check too, or for a short while when they cannot: without
// the address lock, every check would see no send.
func TestSendCountsConcurrent(t *testing.T) {
	t.Parallel()
	e := flowsDB(t)
	const email = "race@example.org"
	fs, cs := e.sharedEmail(t, 10, email)
	var (
		wg      sync.WaitGroup
		arrived sync.WaitGroup
		all     = make(chan struct{})
	)
	arrived.Add(len(fs))
	go func() { arrived.Wait(); close(all) }()
	rendezvous := func() {
		arrived.Done()
		select {
		case <-all:
		case <-time.After(200 * time.Millisecond):
		}
	}
	for i := range fs {
		wg.Go(func() { e.trySendAfter(t, fs[i], cs[i], email, rendezvous) })
	}
	wg.Wait()
	if total, _ := e.totalSends(t, email); total != 1 {
		t.Errorf("sends %d, want 1", total)
	}
}

// TestSendCountsWindows checks the windows are the caller's and count the sends made within them,
// whatever challenge or account they were made for.
func TestSendCountsWindows(t *testing.T) {
	t.Parallel()
	e := flowsDB(t)
	const email = "windows@example.org"
	fs, cs := e.sharedEmail(t, 2, email)
	_, others := e.sharedEmail(t, 1, "other@example.org")
	for _, d := range []time.Duration{3 * time.Minute, 2 * time.Minute, 90 * time.Second} {
		e.sendAt(t, cs[0], d)
	}
	e.sendAt(t, cs[1], 30*time.Second)
	for range 4 {
		e.sendAt(t, others[0], 0)
	}

	for _, c := range []struct {
		w    app.SendWindows
		want app.SendCounts
	}{
		{defaultWindows, app.SendCounts{Short: 1, Long: 4}},
		{app.SendWindows{Short: 2 * time.Minute, Long: time.Hour}, app.SendCounts{Short: 2, Long: 4}},
		{app.SendWindows{Short: 10 * time.Second, Long: 100 * time.Second}, app.SendCounts{Short: 0, Long: 2}},
		{app.SendWindows{Short: 10 * time.Second, Long: 20 * time.Second}, app.SendCounts{}},
	} {
		var got app.SendCounts
		err := e.withChallenges(t, fs[0], func(ctx context.Context, _ []flow.ChallengeRecord) error {
			var err error
			got, err = e.flows.SendCounts(ctx, "email", email, c.w)
			return err
		})
		if err != nil || got != c.want {
			t.Errorf("SendCounts(%v) = %+v, %v; want %+v", c.w, got, err, c.want)
		}
	}

	if _, err := e.flows.SendCounts(t.Context(), "email", email, defaultWindows); !errors.Is(err, postgres.ErrNoTransaction) {
		t.Errorf("outside a transaction: %v, want ErrNoTransaction", err)
	}
	for _, w := range []app.SendWindows{{Short: time.Hour, Long: time.Minute}, {Short: 0, Long: time.Hour}} {
		err := e.uow.Do(t.Context(), func(ctx context.Context) error {
			_, err := e.flows.SendCounts(ctx, "email", email, w)
			return err
		})
		if err == nil {
			t.Errorf("SendCounts(%v) accepted", w)
		}
	}
}

// TestSendCountsLongLivedChallenge checks that the sends of a challenge made before the long
// window do not count once it is sent again: a verification link lives 24 h, and counting all its
// sends whenever one was recent would let one send an hour hold the address at its limit.
func TestSendCountsLongLivedChallenge(t *testing.T) {
	t.Parallel()
	e := flowsDB(t)
	const email = "long@example.org"
	fs, cs := e.sharedEmail(t, 2, email)
	for h := 10; h > 5; h-- {
		e.sendAt(t, cs[0], time.Duration(h)*time.Hour)
	}
	e.sendAt(t, cs[0], 2*time.Minute)

	var got app.SendCounts
	err := e.withChallenges(t, fs[1], func(ctx context.Context, _ []flow.ChallengeRecord) error {
		var err error
		got, err = e.flows.SendCounts(ctx, "email", email, defaultWindows)
		return err
	})
	if err != nil || got != (app.SendCounts{Short: 0, Long: 1}) {
		t.Errorf("SendCounts = %+v, %v; want {Short:0 Long:1}", got, err)
	}
	if !e.trySend(t, fs[1], cs[1], email) {
		t.Error("a send to the address was refused, with one send in the hour")
	}
}

// TestExhaustedSince checks the L-9 cooldown query: only challenges to the address closed
// unconsumed with their attempts used up, within the window.
func TestExhaustedSince(t *testing.T) {
	t.Parallel()
	e := flowsDB(t)
	const email = "cool@example.org"
	_, cs := e.sharedEmail(t, 5, email)
	exhausted, consumed, expired, open, old := cs[0], cs[1], cs[2], cs[3], cs[4]
	e.exec(t, "UPDATE challenges SET attempts = 3, closed_at = now() - interval '5 minutes', secret = NULL WHERE id = ?", exhausted.ID)
	e.exec(t, "UPDATE challenges SET attempts = 3, closed_at = now() - interval '1 minute', consumed_at = now() - interval '1 minute', secret = NULL WHERE id = ?", consumed.ID)
	e.exec(t, "UPDATE challenges SET attempts = 2, closed_at = now() - interval '1 minute', secret = NULL WHERE id = ?", expired.ID)
	e.exec(t, "UPDATE challenges SET attempts = 2 WHERE id = ?", open.ID)
	e.exec(t, "UPDATE challenges SET attempts = 3, closed_at = now() - interval '20 minutes', secret = NULL WHERE id = ?", old.ID)

	var want time.Time
	if err := e.su.QueryRowContext(t.Context(), "SELECT closed_at FROM challenges WHERE id = ?", exhausted.ID).Scan(&want); err != nil {
		t.Fatal(err)
	}
	got, err := e.flows.ExhaustedSince(t.Context(), "email", email, 15*time.Minute)
	if err != nil || got == nil || !got.Equal(want) {
		t.Errorf("ExhaustedSince(15m) = %v, %v; want %v", got, err, want)
	}
	if got, err := e.flows.ExhaustedSince(t.Context(), "email", email, 2*time.Minute); err != nil || got != nil {
		t.Errorf("ExhaustedSince(2m) = %v, %v; want nil", got, err)
	}
	if got, err := e.flows.ExhaustedSince(t.Context(), "email", "else@example.org", time.Hour); err != nil || got != nil {
		t.Errorf("another address: %v, %v; want nil", got, err)
	}
	for _, within := range []time.Duration{0, -time.Minute} {
		if got, err := e.flows.ExhaustedSince(t.Context(), "email", email, within); err == nil {
			t.Errorf("ExhaustedSince(%v) = %v, accepted", within, got)
		}
	}
}

// TestFlowsCountOpened checks L-6's count (TDD-07 §2): the account's flows of the kind opened in
// the window, open or closed, and nothing else; it needs the account lock.
func TestFlowsCountOpened(t *testing.T) {
	t.Parallel()
	e := flowsDB(t)
	acc, other := e.flowAccount(t), e.flowAccount(t)
	// Three resets: the second replaces the first (cancelled), the third is completed.
	var resets []flow.NewFlow
	for i := range 3 {
		f := e.newFlow(acc, flow.KindPasswordReset, handle(fmt.Sprint("reset", i)))
		e.open(t, f)
		resets = append(resets, f)
	}
	e.locked(t, resets[2], func(ctx context.Context, f flow.Flow) error { return e.flows.Complete(ctx, f.ID) })
	e.open(t, e.newFlow(acc, flow.KindRegistration, handle("registration")))
	e.open(t, e.newFlow(other, flow.KindPasswordReset, handle("other")))
	old := e.newFlow(acc, flow.KindPasswordReset, handle("old"))
	e.open(t, old)
	if _, err := e.su.ExecContext(t.Context(), "UPDATE flows SET created_at = now() - interval '61 minutes' WHERE id = ?",
		old.ID); err != nil {
		t.Fatal(err)
	}
	count := func(ctx context.Context) (int, error) {
		return e.flows.CountOpened(ctx, acc, flow.KindPasswordReset, time.Hour)
	}
	var n int
	e.do(t, func(ctx context.Context) error {
		if _, err := e.repo.GetForUpdate(ctx, acc); err != nil {
			return err
		}
		var err error
		n, err = count(ctx)
		return err
	})
	if n != 3 {
		t.Errorf("count = %d, want 3 (open, replaced and completed; not the old one, another kind or account)", n)
	}
	if _, err := count(t.Context()); !errors.Is(err, postgres.ErrNoTransaction) {
		t.Errorf("outside a transaction: %v, want ErrNoTransaction", err)
	}
	if err := e.uow.Do(t.Context(), func(ctx context.Context) error { _, err := count(ctx); return err }); !errors.Is(err, postgres.ErrLockOrder) {
		t.Errorf("without the account lock: %v, want ErrLockOrder", err)
	}
}

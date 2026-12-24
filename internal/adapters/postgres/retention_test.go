package postgres_test

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
)

// retentionEnv is the retention store beside the flows and idempotency repositories.
type retentionEnv struct {
	*flowsEnv
	keys *keysEnv
	ret  *postgres.Retention
}

func retentionDB(t *testing.T) *retentionEnv {
	t.Helper()
	e := flowsDB(t)
	return &retentionEnv{
		flowsEnv: e,
		keys:     &keysEnv{accountsEnv: e.accountsEnv, keys: postgres.NewIdempotencyKeys(e.app, e.fc)},
		ret:      postgres.NewRetention(e.app),
	}
}

// batch is a purge or clearing method of the store.
type batch = func(ctx context.Context, olderThan time.Duration, limit int) (int, error)

// purge runs fn once with room for every row, in a transaction, and checks how many it took.
func (e *retentionEnv) purge(t *testing.T, fn batch, olderThan time.Duration, want int) {
	t.Helper()
	e.purgeN(t, fn, olderThan, 100, want)
}

// purgeN is purge with a limit.
func (e *retentionEnv) purgeN(t *testing.T, fn batch, olderThan time.Duration, limit, want int) {
	t.Helper()
	var n int
	e.do(t, func(ctx context.Context) error {
		var err error
		n, err = fn(ctx, olderThan, limit)
		return err
	})
	if n != want {
		t.Errorf("the batch took %d rows, want %d", n, want)
	}
}

// strings reads one text column as superuser, sorted.
func (e *retentionEnv) strings(t *testing.T, query string, args ...any) []string {
	t.Helper()
	rows, err := e.su.QueryContext(t.Context(), query, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return out
}

// check compares the names query returns with want.
func (e *retentionEnv) check(t *testing.T, what string, want []string, query string, args ...any) {
	t.Helper()
	if got := e.strings(t, query, args...); !slices.Equal(got, want) {
		t.Errorf("%s: %q are left, want %q", what, got, want)
	}
}

// TestPurgeByAge checks each kind without children: rows a second past the horizon go, rows a
// minute inside it stay.
func TestPurgeByAge(t *testing.T) {
	t.Parallel()
	const horizon = 10 * day
	for _, tc := range []struct {
		name, insert, left string // insert takes a name and an age in seconds
		run                func(r *postgres.Retention) batch
	}{
		{"idempotency keys", `INSERT INTO idempotency_keys (caller, key, request_hash, created_at)
			VALUES ('service:a', ?, '\x00', now() - make_interval(secs => ?))`, "SELECT key FROM idempotency_keys",
			func(r *postgres.Retention) batch { return r.PurgeIdempotencyKeys }},
		{"client assertions", `INSERT INTO client_assertions (client_id, jti, expires_at)
			VALUES ('billing', ?, now() - make_interval(secs => ?))`, "SELECT jti FROM client_assertions",
			func(r *postgres.Retention) batch { return r.PurgeClientAssertions }},
		{"published outbox", `INSERT INTO outbox (id, destination, type, body, created_at, next_attempt_at, published_at)
			SELECT gen_random_uuid(), 'delivery', n, jsonb_build_object('request_id', n), now(), now(), now() - make_interval(secs => ?)
			FROM (VALUES (?)) v(n)`, "SELECT type FROM outbox",
			func(r *postgres.Retention) batch { return r.PurgeOutbox }},
		{"throttles", `INSERT INTO sign_in_throttles (account_id, bucket, updated_at)
			SELECT id, ?, now() - make_interval(secs => ?) FROM accounts`, "SELECT bucket FROM sign_in_throttles",
			func(r *postgres.Retention) batch { return r.PurgeThrottles }},
		{"sms budget", `INSERT INTO sms_budget (hour, sent)
			SELECT now() - make_interval(secs => ?), CASE ? WHEN 'old' THEN 1 ELSE 2 END`, "SELECT CASE sent WHEN 1 THEN 'old' ELSE 'new' END FROM sms_budget",
			func(r *postgres.Retention) batch { return r.PurgeSMSBudget }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := retentionDB(t)
			e.flowAccount(t)
			for name, age := range map[string]time.Duration{"old": horizon + time.Second, "new": horizon - time.Minute} {
				args := []any{name, age.Seconds()}
				if tc.name == "published outbox" || tc.name == "sms budget" {
					slices.Reverse(args)
				}
				e.exec(t, tc.insert, args...)
			}
			e.purge(t, tc.run(e.ret), horizon, 1)
			e.check(t, tc.name, []string{"new"}, tc.left)
		})
	}
}

// TestPurgeOutboxKeepsUnpublished checks that a pending, leased or parked row is never purged,
// however old, and that a parked row an operator skipped, which is published, is.
func TestPurgeOutboxKeepsUnpublished(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	for name, set := range map[string]string{
		"pending":   "attempts = 0",
		"leased":    "attempts = 3, next_attempt_at = now() + interval '30 seconds'",
		"parked":    "attempts = 20, parked_at = now() - interval '1 year'",
		"skipped":   "parked_at = now() - interval '1 year', published_at = now() - interval '1 year'",
		"published": "published_at = now() - interval '1 year'",
	} {
		e.exec(t, `INSERT INTO outbox (id, destination, type, body, created_at, next_attempt_at)
			VALUES (gen_random_uuid(), 'delivery', ?0, jsonb_build_object('request_id', ?0::text), now() - interval '1 year', now() - interval '1 year')`, name)
		e.exec(t, "UPDATE outbox SET "+set+" WHERE type = ?", name)
	}
	e.purge(t, e.ret.PurgeOutbox, 7*day, 2)
	e.check(t, "outbox", []string{"leased", "parked", "pending"}, "SELECT type FROM outbox")
}

// TestPurgeBatchLimit checks that a batch takes at most its limit, oldest first.
func TestPurgeBatchLimit(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	e.exec(t, `INSERT INTO client_assertions (client_id, jti, expires_at)
		SELECT 'billing', g::text, now() - g * interval '1 hour' FROM generate_series(1, 5) g`)
	for _, want := range []struct {
		n    int
		left []string
	}{{2, []string{"1", "2", "3"}}, {2, []string{"1"}}, {1, nil}, {0, nil}} {
		n, err := e.ret.PurgeClientAssertions(t.Context(), 0, 2)
		if err != nil || n != want.n {
			t.Fatalf("batch = %d, %v; want %d", n, err, want.n)
		}
		e.check(t, "assertions", want.left, "SELECT jti FROM client_assertions")
	}
}

// oldKey stores a response under req, then ages the key past its day.
func (e *retentionEnv) oldKey(t *testing.T, req app.IdempotencyRequest) {
	t.Helper()
	e.keys.store(t, req, created)
	e.exec(t, "UPDATE idempotency_keys SET created_at = now() - interval '25 hours' WHERE key = ?", req.Key)
}

// TestPurgeSkipsClaimedKey checks that a purge neither waits for nor deletes an old key that a
// request is claiming again: its response then replays (I-9).
func TestPurgeSkipsClaimedKey(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	req := idemRequest("client:support", "k-1", "a")
	e.oldKey(t, req)
	claimed, release, done := e.keys.holdKey(t, req, &created)
	<-claimed

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if n, err := e.ret.PurgeIdempotencyKeys(ctx, day, 100); err != nil || n != 0 {
		t.Errorf("purge beside the claim = %d, %v; want 0 at once", n, err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	e.purge(t, e.ret.PurgeIdempotencyKeys, day, 0)
	if got := e.keys.claim(t, req); got == nil {
		t.Error("I-9: the key claimed again was purged; its request would apply twice")
	}
}

// TestClaimWaitsForPurge checks the other order: a claim of an old key that a purge is deleting
// waits for the purge, then takes the key.
func TestClaimWaitsForPurge(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	req := idemRequest("client:support", "k-1", "a")
	e.oldKey(t, req)
	purged, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- e.uow.Do(context.Background(), func(ctx context.Context) error {
			n, err := e.ret.PurgeIdempotencyKeys(ctx, day, 100)
			if n != 1 {
				t.Errorf("the purge took %d keys, want 1", n)
			}
			close(purged)
			<-release
			return err
		})
	}()
	<-purged
	go func() {
		defer close(release)
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			var waiting bool
			if err := e.su.QueryRowContext(context.Background(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
				WHERE datname = current_database() AND wait_event_type = 'Lock')`).Scan(&waiting); err != nil {
				t.Errorf("read waits: %v", err)
				return
			}
			if waiting {
				return
			}
		}
		t.Error("the claim did not wait for the purge")
	}()
	e.keys.store(t, req, created) // fails the test unless it takes the key
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := e.keys.claim(t, req); got == nil {
		t.Error("I-9: the key taken after the purge is lost")
	}
}

// TestPurgeRacesClaims runs purges beside claims of the same old keys: every key is applied once
// more, no more (I-9). It goes on until a purge has taken a key, or the race was not run.
func TestPurgeRacesClaims(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	stop := make(chan struct{})
	var purges sync.WaitGroup
	var purged atomic.Int64
	for range 2 {
		purges.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				n, err := e.ret.PurgeIdempotencyKeys(context.Background(), day, 100)
				if err != nil {
					t.Errorf("purge: %v", err)
					return
				}
				purged.Add(int64(n))
			}
		})
	}
	for i := 0; i < 20 || (purged.Load() == 0 && i < 200); i++ {
		req := idemRequest("client:support", uuid.NewString(), "a")
		e.oldKey(t, req)
		var applied atomic.Int32
		var claims sync.WaitGroup
		for range 6 {
			claims.Go(func() {
				if err := e.uow.Do(context.Background(), func(ctx context.Context) error {
					got, err := e.keys.keys.Claim(ctx, req, day)
					if err != nil || got != nil {
						return err
					}
					applied.Add(1)
					return e.keys.keys.Store(ctx, req, created)
				}); err != nil {
					t.Errorf("claim: %v", err)
				}
			})
		}
		claims.Wait()
		if n := applied.Load(); n != 1 {
			t.Errorf("I-9: the request applied %d times, want 1", n)
		}
	}
	close(stop)
	purges.Wait()
	if purged.Load() == 0 {
		t.Error("no purge took a key")
	}
}

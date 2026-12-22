package jobs_test

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uptrace/bun"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
	"github.com/arafat-hasan/auth1/internal/worker/jobs"
)

// dbConfig writes dsn to a file and returns the database section naming it.
func dbConfig(t *testing.T, dsn string) config.Database {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(path, []byte(dsn), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.Database{DSNFile: config.NewSecretFile(path), MaxConns: 2}
}

// errHeldBack is handOver's answer while it keeps a lost replica from competing.
var errHeldBack = errors.New("held back by the test")

// handOver is a replica's elector that the test can keep from competing again once its connection
// is lost. Without that, the old leader may reconnect and win its lock again before the other
// replica tries: still one leader, but no hand-over to check.
type handOver struct {
	jobs.Elector
	hold     atomic.Bool // set before the connection is killed, cleared to let the replica compete
	lost     atomic.Bool // Lead failed while hold was set
	heldBack atomic.Bool // Lead was called again since: the run before the loss has ended
	follower atomic.Bool // Lead answered, after the loss, that another replica leads
}

func (h *handOver) Lead(ctx context.Context, lock int32) (bool, error) {
	lost := h.lost.Load()
	if lost && h.hold.Load() {
		h.heldBack.Store(true)
		return false, errHeldBack
	}
	ok, err := h.Elector.Lead(ctx, lock)
	switch {
	case err != nil && h.hold.Load():
		h.lost.Store(true)
	case err == nil && lost && !ok:
		h.follower.Store(true)
	}
	return ok, err
}

// replica is one instance's scheduler, with its own leader connection and run count.
type replica struct {
	runs counting
	lead *handOver
	stop func()
}

func newReplica(t *testing.T, dsn string) *replica {
	t.Helper()
	l, err := postgres.NewLeader(dbConfig(t, dsn), config.EnvDevelopment, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	r := &replica{lead: &handOver{Elector: l}}
	// CheckEvery also bounds each connect, so it stays at its default: 50 ms, the job's interval,
	// is too short on a loaded machine.
	s, err := jobs.New(jobs.Options{Elector: r.lead,
		Jobs: []jobs.Job{{Name: "flow-expiry", Lock: 1, Every: 50 * time.Millisecond, Run: r.runs.run}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	r.stop = func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
		_ = l.Close(context.Background())
	}
	t.Cleanup(r.stop)
	return r
}

// holder returns the backend pid holding the job lock 1 in the test's database (pg_locks shows
// every database on the server, and advisory locks are per database).
func holder(t *testing.T, su *bun.DB) int {
	t.Helper()
	var pid int
	if err := su.QueryRowContext(t.Context(), `
		SELECT pid FROM pg_locks
		WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database())
		  AND locktype = 'advisory' AND classid = ? AND objid = 1 AND objsubid = 2 AND granted`,
		postgres.JobLockClass).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid
}

// TestTwoSchedulersOneLeader checks WP-58's hand-over: of two schedulers, only the leader runs the
// job; when its lock connection is killed, the other takes over, and the old leader stops and,
// connected again, follows.
func TestTwoSchedulersOneLeader(t *testing.T) {
	t.Parallel()
	dsn := pgtest.DSN(t)
	su, err := postgres.Open(dbConfig(t, dsn), config.EnvDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = su.Close() })
	appDSN := pgtest.As(t, dsn, pgtest.App)
	a, b := newReplica(t, appDSN), newReplica(t, appDSN)

	eventually(t, 30*time.Second, "a leader runs", func() bool { return a.runs.runs.Load()+b.runs.runs.Load() >= 5 })
	leader, follower := a, b
	if b.runs.runs.Load() > 0 {
		leader, follower = b, a
	}
	if n := follower.runs.runs.Load(); n != 0 {
		t.Fatalf("both ran: %d and %d runs", leader.runs.runs.Load(), n)
	}

	leader.lead.hold.Store(true)
	if _, err := su.ExecContext(t.Context(), "SELECT pg_terminate_backend(?, 5000)", holder(t, su)); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "the follower takes over", func() bool { return follower.runs.runs.Load() > 0 })
	eventually(t, 30*time.Second, "the old leader notices", leader.lead.heldBack.Load)
	stopped := leader.runs.runs.Load()
	keepsRunning := func(when string) {
		ran := follower.runs.runs.Load()
		eventually(t, 30*time.Second, "the new leader runs "+when, func() bool { return follower.runs.runs.Load() >= ran+5 })
	}
	keepsRunning("while the old one is held back")
	leader.lead.hold.Store(false)
	eventually(t, 30*time.Second, "the old leader follows", leader.lead.follower.Load)
	keepsRunning("beside the old one")
	if n := leader.runs.runs.Load(); n != stopped {
		t.Errorf("the old leader ran %d more times after the hand-over", n-stopped)
	}
}

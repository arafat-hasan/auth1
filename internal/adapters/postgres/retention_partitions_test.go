package postgres_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
)

// partitions creates the audit partitions months ahead, in a transaction.
func (e *retentionEnv) partitions(t *testing.T, months int) (n int, err error) {
	t.Helper()
	err = e.uow.Do(t.Context(), func(ctx context.Context) error {
		var err error
		n, err = e.ret.CreateAuditPartitions(ctx, months)
		return err
	})
	return n, err
}

// wantMonths are the names of the partitions of this UTC month and the next months.
func (e *retentionEnv) wantMonths(t *testing.T, months int) []string {
	t.Helper()
	return e.strings(t, `SELECT 'auth_audit_' || to_char(date_trunc('month', now() AT TIME ZONE 'UTC') + n * interval '1 month', 'YYYY_MM')
		FROM generate_series(0, ?) n`, months)
}

const partitionNames = "SELECT inhrelid::regclass::text FROM pg_inherits WHERE inhparent = 'auth_audit'::regclass"

// TestCreateAuditPartitions checks, as auth1_app, that partitions exist for the months ahead, that
// a second run creates none, that a year ahead, which crosses a year end, leaves no gap, and that
// a row of each month then has a partition.
func TestCreateAuditPartitions(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	for _, tc := range []struct{ months, created int }{{2, 1}, {2, 0}, {12, 10}, {12, 0}} {
		if n, err := e.partitions(t, tc.months); err != nil || n != tc.created {
			t.Fatalf("%d months ahead: created %d, %v; want %d", tc.months, n, err, tc.created)
		}
		e.check(t, "partitions", e.wantMonths(t, max(tc.months, 2)), partitionNames)
	}
	if got := e.wantMonths(t, 12); got[0][:15] == got[len(got)-1][:15] {
		t.Fatalf("the months %q cross no year end", got)
	}
	// The first and last instants of every month.
	if _, err := e.app.ExecContext(t.Context(), `
		INSERT INTO auth_audit (at, actor_kind, action, outcome)
		SELECT s.at, 'system', 'x', 'success' FROM generate_series(0, 12) n,
			LATERAL (SELECT (date_trunc('month', now() AT TIME ZONE 'UTC') + n * interval '1 month') AT TIME ZONE 'UTC' AS from_,
			                (date_trunc('month', now() AT TIME ZONE 'UTC') + (n + 1) * interval '1 month') AT TIME ZONE 'UTC' AS to_) m,
			LATERAL (VALUES (m.from_), (m.to_ - interval '1 microsecond')) s(at)`); err != nil {
		t.Errorf("a row has no partition: %v", err)
	}
	if _, err := e.ret.CreateAuditPartitions(t.Context(), 2); !errors.Is(err, postgres.ErrNoTransaction) {
		t.Errorf("outside a transaction: %v, want ErrNoTransaction", err)
	}
}

// TestCreateAuditPartitionsLockTimeout checks that creating a partition, which locks auth_audit
// against every audit write, gives up after 2 s behind a long transaction rather than queue every
// request that audits behind itself, that the timeout does not outlive the transaction, and that a run
// with no partition missing waits for nothing.
func TestCreateAuditPartitionsLockTimeout(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	hold, err := e.su.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback() }()
	if _, err := hold.ExecContext(t.Context(), "LOCK TABLE auth_audit IN ROW EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	err = e.uow.Do(ctx, func(ctx context.Context) error {
		_, err := e.ret.CreateAuditPartitions(ctx, 2)
		return err
	})
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "55P03" {
		t.Errorf("behind a lock: %v, want lock_not_available", err)
	}
	if d := time.Since(start); d > 8*time.Second {
		t.Errorf("gave up after %v, want about 2 s", d)
	}
	if err := hold.Rollback(); err != nil {
		t.Fatal(err)
	}
	if n, err := e.partitions(t, 2); err != nil || n != 1 {
		t.Errorf("the next run created %d, %v; want 1", n, err)
	}
	again, err := e.su.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = again.Rollback() }()
	if _, err := again.ExecContext(t.Context(), "LOCK TABLE auth_audit IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	if n, err := e.partitions(t, 2); err != nil || n != 0 {
		t.Errorf("none missing, behind a lock: %d, %v; want 0 and no wait", n, err)
	}
	if err := again.Rollback(); err != nil {
		t.Fatal(err)
	}
	var timeouts []string
	conns := make([]interface{ Close() error }, 0, 12)
	for range 12 { // every pooled connection
		c, err := e.app.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		var s string
		if err := c.QueryRowContext(t.Context(), "SHOW lock_timeout").Scan(&s); err != nil {
			t.Fatal(err)
		}
		timeouts = append(timeouts, s)
	}
	for _, c := range conns {
		_ = c.Close()
	}
	if slices.ContainsFunc(timeouts, func(s string) bool { return s != "0" }) {
		t.Errorf("lock_timeout %q on the pool, want 0", timeouts)
	}
}

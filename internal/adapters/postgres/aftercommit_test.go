package postgres_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
)

// calls records the hooks that ran, in order.
type calls []string

func (c *calls) hook(ctx context.Context, name string) {
	app.AfterCommit(ctx, func(context.Context) { *c = append(*c, name) })
}

func (c *calls) want(t *testing.T, names ...string) {
	t.Helper()
	if diff := cmp.Diff(names, []string(*c), cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("hooks run (-want +got):\n%s", diff)
	}
}

// TestAfterCommitRunsOnceCommitted: a hook runs after the outermost Do commits, once, when what
// the transaction wrote is visible to others.
func TestAfterCommitRunsOnceCommitted(t *testing.T) {
	t.Parallel()
	db := itemsDB(t, 2)
	uow := newUoW(db)
	var c calls
	seen := -1
	var hookErr error
	if err := uow.Do(t.Context(), func(ctx context.Context) error {
		if err := insert(ctx, db, 1); err != nil {
			return err
		}
		c.hook(ctx, "outer")
		app.AfterCommit(ctx, func(ctx context.Context) { // ctx is outside the transaction
			hookErr = postgres.Conn(ctx, db).QueryRowContext(ctx, "SELECT count(*) FROM items").Scan(&seen)
		})
		if err := uow.Do(ctx, func(ctx context.Context) error { c.hook(ctx, "joined"); return nil }); err != nil {
			return err
		}
		c.want(t) // nothing before the commit, the joined Do's end included
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c.want(t, "outer", "joined")
	if hookErr != nil || seen != 1 {
		t.Errorf("the hook saw %d rows from outside the transaction, %v; want 1", seen, hookErr)
	}
}

// TestAfterCommitNotAfterRollback: an error, a panic or a failed commit drops the hooks.
func TestAfterCommitNotAfterRollback(t *testing.T) {
	t.Parallel()
	db := itemsDB(t, 2)
	uow := newUoW(db)
	var c calls
	if err := uow.Do(t.Context(), func(ctx context.Context) error {
		c.hook(ctx, "error")
		return errSentinel
	}); !errors.Is(err, errSentinel) {
		t.Errorf("Do = %v, want fn's error", err)
	}
	func() {
		defer func() { _ = recover() }()
		_ = uow.Do(t.Context(), func(ctx context.Context) error {
			c.hook(ctx, "panic")
			panic("stop")
		})
	}()
	if _, err := db.ExecContext(t.Context(), "CREATE TABLE d (id int, CONSTRAINT d_id UNIQUE (id) DEFERRABLE INITIALLY DEFERRED)"); err != nil {
		t.Fatal(err)
	}
	if err := uow.Do(t.Context(), func(ctx context.Context) error {
		c.hook(ctx, "commit")
		_, err := postgres.Conn(ctx, db).ExecContext(ctx, "INSERT INTO d (id) VALUES (1), (1)")
		return err
	}); err == nil {
		t.Error("the commit did not fail")
	}
	c.want(t)
}

// TestAfterCommitSavepoint: a savepoint that rolls back drops the hooks registered since, nested
// ones included, and keeps the earlier ones; one that is released keeps its own.
func TestAfterCommitSavepoint(t *testing.T) {
	t.Parallel()
	db := itemsDB(t, 2)
	uow := newUoW(db)
	var c calls
	if err := uow.Do(t.Context(), func(ctx context.Context) error {
		c.hook(ctx, "before")
		_ = uow.Savepoint(ctx, func(ctx context.Context) error {
			c.hook(ctx, "undone")
			_ = uow.Savepoint(ctx, func(ctx context.Context) error { c.hook(ctx, "undone inside"); return nil })
			return errSentinel
		})
		if err := uow.Savepoint(ctx, func(ctx context.Context) error { c.hook(ctx, "kept"); return nil }); err != nil {
			return err
		}
		c.hook(ctx, "after")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c.want(t, "before", "kept", "after")
}

// TestAfterCommitOutsideTransaction: with no transaction there is nothing to wait for.
func TestAfterCommitOutsideTransaction(t *testing.T) {
	t.Parallel()
	var c calls
	c.hook(t.Context(), "now")
	c.want(t, "now")
}

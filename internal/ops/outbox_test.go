package ops_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/ops"
)

// fakeStore is a ParkedOutbox over a map of parked rows.
type fakeStore struct {
	parked map[uuid.UUID]app.ParkedRow
	err    error
}

func (f *fakeStore) ListParked(_ context.Context, limit int) ([]app.ParkedRow, error) {
	if f.err != nil {
		return nil, f.err
	}
	var out []app.ParkedRow
	for _, r := range f.parked {
		if len(out) < limit {
			out = append(out, r)
		}
	}
	return out, nil
}

func (f *fakeStore) take(id uuid.UUID) (app.ParkedRow, error) {
	if f.err != nil {
		return app.ParkedRow{}, f.err
	}
	r, ok := f.parked[id]
	if !ok {
		return app.ParkedRow{}, fmt.Errorf("row %s: %w", id, app.ErrNotParked)
	}
	delete(f.parked, id)
	return r, nil
}

func (f *fakeStore) Retry(_ context.Context, id uuid.UUID) (app.ParkedRow, error) { return f.take(id) }
func (f *fakeStore) Skip(_ context.Context, id uuid.UUID) (app.ParkedRow, error)  { return f.take(id) }

// fakeUoW runs fn, marking ctx as inside a transaction.
type fakeUoW struct{}

type txKey struct{}

func (u *fakeUoW) Do(ctx context.Context, fn func(ctx context.Context) error) error {
	return fn(context.WithValue(ctx, txKey{}, true))
}

// fakeAudit records entries, and whether each was written inside the transaction.
type fakeAudit struct {
	entries []app.AuditEntry
	inTx    []bool
}

func (a *fakeAudit) Write(ctx context.Context, e app.AuditEntry) error {
	if err := errors.Join(ctx.Err(), e.Check()); err != nil {
		return err
	}
	a.entries = append(a.entries, e)
	a.inTx = append(a.inTx, ctx.Value(txKey{}) != nil)
	return nil
}

func newOutbox(t *testing.T, rows ...app.ParkedRow) (*ops.Outbox, *fakeStore, *fakeAudit) {
	t.Helper()
	store := &fakeStore{parked: map[uuid.UUID]app.ParkedRow{}}
	for _, r := range rows {
		store.parked[r.ID] = r
	}
	audit := &fakeAudit{}
	o, err := ops.NewOutbox(store, &fakeUoW{}, audit)
	if err != nil {
		t.Fatal(err)
	}
	return o, store, audit
}

// addrs compares the entries' IPs as values.
var addrs = cmpopts.EquateComparable(netip.Addr{})

func parkedRow() app.ParkedRow {
	return app.ParkedRow{
		ID: uuid.Must(uuid.NewV7()), Destination: "event", Type: app.EventDeleted, Subject: uuid.New(),
		Attempts: 20, ParkedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), LastError: "parked: nack",
	}
}

func TestNewOutboxRefuses(t *testing.T) {
	t.Parallel()
	store, uow, audit := &fakeStore{}, &fakeUoW{}, &fakeAudit{}
	for name, args := range map[string][3]any{
		"no store": {nil, uow, audit}, "no unit of work": {store, nil, audit}, "no audit": {store, uow, nil},
	} {
		s, _ := args[0].(app.ParkedOutbox)
		u, _ := args[1].(app.UnitOfWork)
		a, _ := args[2].(app.AuditWriter)
		if _, err := ops.NewOutbox(s, u, a); err == nil {
			t.Errorf("%s: NewOutbox accepted it", name)
		}
	}
}

// TestOpsAudited checks SDD §6: every operator command is audited, as the operator, once; a
// refusal as a failure; and no row body in the details.
func TestOpsAudited(t *testing.T) {
	t.Parallel()
	row := parkedRow()

	t.Run("list", func(t *testing.T) {
		t.Parallel()
		o, _, audit := newOutbox(t, row)
		got, err := o.List(t.Context(), "alice", 100)
		if err != nil || len(got) != 1 {
			t.Fatalf("List = %v, %v", got, err)
		}
		want := []app.AuditEntry{{ActorKind: app.ActorOperator, ActorID: "alice", Action: "outbox.list",
			Outcome: app.OutcomeSuccess, Details: map[string]any{"count": 1}}}
		if diff := cmp.Diff(want, audit.entries, addrs); diff != "" {
			t.Errorf("audit (-want +got):\n%s", diff)
		}
	})
	for _, op := range []string{"retry", "skip"} {
		t.Run(op, func(t *testing.T) {
			t.Parallel()
			o, store, audit := newOutbox(t, row)
			act := o.Retry
			if op == "skip" {
				act = o.Skip
			}
			got, err := act(t.Context(), "alice", row.ID)
			if err != nil || got != row {
				t.Fatalf("%s = %+v, %v", op, got, err)
			}
			if len(store.parked) != 0 {
				t.Error("the row is still parked")
			}
			want := []app.AuditEntry{{AccountID: row.Subject, ActorKind: app.ActorOperator, ActorID: "alice",
				Action: "outbox." + op, Outcome: app.OutcomeSuccess,
				Details: map[string]any{"row": row.ID.String(), "destination": "event", "type": app.EventDeleted}}}
			if diff := cmp.Diff(want, audit.entries, addrs); diff != "" {
				t.Errorf("audit (-want +got):\n%s", diff)
			}
			if !audit.inTx[0] {
				t.Error("the success was audited outside the change's transaction")
			}

			// Again: the row is no longer parked.
			if _, err := act(t.Context(), "alice", row.ID); !errors.Is(err, app.ErrNotParked) {
				t.Fatalf("second %s = %v, want ErrNotParked", op, err)
			}
			if len(audit.entries) != 2 {
				t.Fatalf("audit = %+v, want a failure entry", audit.entries)
			}
			wantFail := app.AuditEntry{ActorKind: app.ActorOperator, ActorID: "alice", Action: "outbox." + op,
				Outcome: app.OutcomeFailure, Details: map[string]any{"row": row.ID.String(), "reason": "not parked"}}
			if diff := cmp.Diff(wantFail, audit.entries[1], addrs); diff != "" {
				t.Errorf("failure audit (-want +got):\n%s", diff)
			}
			b, _ := json.Marshal(audit.entries)
			if strings.Contains(string(b), "body") {
				t.Errorf("audit holds a body: %s", b)
			}
		})
	}
}

// TestOpsActor checks that a command names its operator: 1 to 128 printable characters.
func TestOpsActor(t *testing.T) {
	t.Parallel()
	o, _, audit := newOutbox(t, parkedRow())
	for _, actor := range []string{"", strings.Repeat("a", 129), "al\nice", "ali\x00ce"} {
		if _, err := o.List(t.Context(), actor, 10); !errors.Is(err, ops.ErrActor) {
			t.Errorf("List as %q = %v, want ErrActor", actor, err)
		}
		if _, err := o.Retry(t.Context(), actor, uuid.New()); !errors.Is(err, ops.ErrActor) {
			t.Errorf("Retry as %q = %v, want ErrActor", actor, err)
		}
	}
	if len(audit.entries) != 0 {
		t.Errorf("refused actors were audited: %+v", audit.entries)
	}
	if _, err := o.List(t.Context(), strings.Repeat("a", 128), 10); err != nil {
		t.Errorf("List as a 128-character actor = %v", err)
	}
}

// TestOpsStoreFailure checks that a store failure is returned and audited as one, also when the
// command was interrupted.
func TestOpsStoreFailure(t *testing.T) {
	t.Parallel()
	interrupted, cancel := context.WithCancel(t.Context())
	cancel()
	id := uuid.New()
	for name, tt := range map[string]struct {
		ctx    context.Context
		err    error
		reason string
	}{
		"failed":          {t.Context(), errors.New("database down"), "failed"},
		"interrupted":     {interrupted, context.Canceled, "interrupted"},
		"not parked":      {interrupted, app.ErrNotParked, "not parked"},
		"outcome unknown": {interrupted, fmt.Errorf("%w: %w", app.ErrCommitUnknown, context.Canceled), "outcome unknown"},
	} {
		o, store, audit := newOutbox(t)
		store.err = tt.err
		if _, err := o.List(tt.ctx, "alice", 10); !errors.Is(err, tt.err) {
			t.Errorf("%s: List = %v, want the store's error", name, err)
		}
		if _, err := o.Retry(tt.ctx, "alice", id); !errors.Is(err, tt.err) {
			t.Errorf("%s: Retry = %v, want the store's error", name, err)
		}
		if _, err := o.Skip(tt.ctx, "alice", id); !errors.Is(err, tt.err) {
			t.Errorf("%s: Skip = %v, want the store's error", name, err)
		}
		entry := func(action string, details map[string]any) app.AuditEntry {
			return app.AuditEntry{ActorKind: app.ActorOperator, ActorID: "alice", Action: action, Outcome: app.OutcomeFailure, Details: details}
		}
		want := []app.AuditEntry{entry("outbox.list", map[string]any{"reason": tt.reason}),
			entry("outbox.retry", map[string]any{"row": id.String(), "reason": tt.reason}),
			entry("outbox.skip", map[string]any{"row": id.String(), "reason": tt.reason})}
		if diff := cmp.Diff(want, audit.entries, addrs); diff != "" {
			t.Errorf("%s: audit (-want +got):\n%s", name, diff)
		}
	}
}

// TestOpsFinishedThenInterrupted checks that a run interrupted after its work is audited as done.
func TestOpsFinishedThenInterrupted(t *testing.T) {
	t.Parallel()
	o, _, audit := newOutbox(t, parkedRow())
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := o.List(ctx, "alice", 10); err != nil {
		t.Errorf("List = %v", err)
	}
	if len(audit.entries) != 1 || audit.entries[0].Outcome != app.OutcomeSuccess {
		t.Errorf("audit = %+v, want the success", audit.entries)
	}
}

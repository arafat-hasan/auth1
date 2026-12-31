package ops

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/arafat-hasan/auth1/internal/app"
)

// ActionReencrypt is the audit action of a re-encryption.
const ActionReencrypt = "crypto.reencrypt"

const (
	// ResealBatch is how many rows a step reads, and at most rewrites in one statement.
	ResealBatch = 200
	// resealPasses bounds the passes over the columns.
	resealPasses = 5
	// ResealWait is how long to wait between passes.
	ResealWait = 2 * time.Second
	// maxNamed bounds the unreadable rows a run names.
	maxNamed = 100
)

var (
	// ErrKeyNotActive is returned by Reencrypt when the keyring's active key is not the one the
	// operator named: the command would move the values back to the old key, or find none to move.
	ErrKeyNotActive = errors.New("the field keyring this command reads has another active key")
	// ErrStillSealing is returned by Reencrypt when values under another key keep turning up.
	ErrStillSealing = errors.New("values are still under another key: a replica has not loaded the new active key yet, " +
		"or a transaction holds their rows; check both and run it again")
	// ErrUnreadable is returned by Reencrypt when it could not open some values.
	ErrUnreadable = errors.New("some values open under no key of the keyring and were left as they are")
)

// Reencrypted is what a run did.
type Reencrypted struct {
	Key      uint16         // the active key's id
	Resealed int            // values moved to it
	Columns  map[string]int // Resealed by "<table>.<column>"
	// Unreadable counts the values that could not be opened, by "<table>.<column>".
	Unreadable map[string]int
	// UnreadableRows names the first of them whose row has a uuid for its key.
	UnreadableRows []string
}

// UnreadableCount is how many values could not be opened.
func (r Reencrypted) UnreadableCount() int {
	n := 0
	for _, c := range r.Unreadable {
		n += c
	}
	return n
}

// Fields holds the operator command on the encrypted columns (TDD-01 §3.1).
type Fields struct {
	store app.OperatorFields
	audit app.AuditWriter
	wait  time.Duration
}

// NewFields returns the command, which waits between its passes. It refuses a missing dependency.
func NewFields(store app.OperatorFields, audit app.AuditWriter, wait time.Duration) (*Fields, error) {
	if store == nil || audit == nil || wait < 0 {
		return nil, errors.New("field commands: a store, an audit writer and a wait not below 0 are required")
	}
	return &Fields{store: store, audit: audit, wait: wait}, nil
}

// Reencrypt moves every encrypted value to the key id, beside live traffic: it goes over the
// columns until a pass finds nothing under another key. Every replica must have the new key active
// first; the command checks its own keyring (ErrKeyNotActive), but cannot see that they do, only (as
// ErrStillSealing) that values under another key keep appearing. What an interrupted run rewrote stays, and the next run does the rest.
func (f *Fields) Reencrypt(ctx context.Context, actor string, id uint16) (Reencrypted, error) {
	if err := CheckActor(actor); err != nil {
		return Reencrypted{}, err
	}
	r := run{audit: f.audit, actor: actor, action: ActionReencrypt}
	if active := f.store.ActiveKey(); active != id {
		return Reencrypted{}, r.failed(ctx, map[string]any{"key_id": id, "active_key_id": active},
			fmt.Errorf("%w: key %d, not %d", ErrKeyNotActive, active, id))
	}
	total := Reencrypted{Key: id, Columns: map[string]int{}}
	err := f.reencrypt(ctx, &total)
	if err == nil && len(total.Unreadable) > 0 {
		err = ErrUnreadable
	}
	details := map[string]any{"key_id": id, "values": total.Resealed, "columns": total.Columns, "unreadable": total.UnreadableCount()}
	if err != nil {
		return total, r.failed(ctx, details, err)
	}
	return total, r.finished(ctx, details)
}

func (f *Fields) reencrypt(ctx context.Context, total *Reencrypted) error {
	for pass := 1; ; pass++ {
		found, err := f.pass(ctx, total)
		if err != nil || !found {
			return err
		}
		if pass == resealPasses {
			return ErrStillSealing
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(f.wait):
		}
	}
}

// pass goes once over every column and reports whether it found a value under another key that
// can be opened. The unreadable rows are those of the last pass.
func (f *Fields) pass(ctx context.Context, total *Reencrypted) (found bool, err error) {
	total.Unreadable, total.UnreadableRows = map[string]int{}, nil
	for _, column := range f.store.Columns() {
		for after := []string(nil); ; {
			if err := ctx.Err(); err != nil {
				return found, err
			}
			page, err := f.store.Reseal(ctx, column, after, ResealBatch)
			if page.Resealed > 0 {
				total.Resealed += page.Resealed
				total.Columns[column] += page.Resealed
			}
			if page.Unreadable > 0 {
				total.Unreadable[column] += page.Unreadable
			}
			rows := page.UnreadableRows
			total.UnreadableRows = append(total.UnreadableRows, rows[:min(len(rows), maxNamed-len(total.UnreadableRows))]...)
			found = found || page.Resealed+page.Left > 0
			if err != nil {
				return found, err
			}
			if page.Next == nil {
				break
			}
			after = page.Next
		}
	}
	return found, nil
}

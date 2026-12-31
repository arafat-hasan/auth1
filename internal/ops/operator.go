package ops

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
)

// ErrActor is returned for a missing or malformed operator name: 1 to 128 printable ASCII
// characters, as an Auth1-Actor header.
var ErrActor = errors.New("the operator's name must be 1 to 128 printable ASCII characters")

// lateAuditTimeout bounds the audit entry written after a run's work, which is written even when
// the command was interrupted.
const lateAuditTimeout = 5 * time.Second

// CheckActor returns ErrActor for an operator name that is empty, longer than 128 bytes or not
// printable ASCII. The commands check it themselves; a CLI checks it before opening anything.
func CheckActor(actor string) error {
	if actor == "" || len(actor) > 128 {
		return ErrActor
	}
	for i := range len(actor) {
		if actor[i] < 0x20 || actor[i] > 0x7e {
			return ErrActor
		}
	}
	return nil
}

// run is one run of a command by an operator, for its audit entries (SDD §6).
type run struct {
	audit   app.AuditWriter
	actor   string
	action  string
	account uuid.UUID // uuid.Nil when the run is about no single account
}

// succeeded writes the entry of a success. A change writes it in its own transaction.
func (r run) succeeded(ctx context.Context, details map[string]any) error {
	return r.write(ctx, app.OutcomeSuccess, details)
}

// ErrNotAudited is matched by the error of a run that did all its work, but whose own audit entry could
// not be written.
var ErrNotAudited = errors.New("the run finished, but its audit entry could not be written")

// finished writes the entry of a success whose work is done outside a transaction of the entry's. It
// is written even when ctx has ended since, for the work stands.
func (r run) finished(ctx context.Context, details map[string]any) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lateAuditTimeout)
	defer cancel()
	if err := r.succeeded(ctx, details); err != nil {
		return fmt.Errorf("%w: %w", ErrNotAudited, err)
	}
	return nil
}

// failed writes the entry of a run that ended with err, whose reason is one of a few fixed texts
// and never err's own (G-6), and returns err. It is written even when ctx has ended, so an
// interrupted run leaves its entry. details, which may be nil, say how far the run got.
func (r run) failed(ctx context.Context, details map[string]any, err error) error {
	if details == nil {
		details = map[string]any{}
	}
	details["reason"] = reason(ctx, err)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), lateAuditTimeout)
	defer cancel()
	return errors.Join(err, r.write(ctx, app.OutcomeFailure, details))
}

func (r run) write(ctx context.Context, outcome app.Outcome, details map[string]any) error {
	if err := r.audit.Write(ctx, app.AuditEntry{AccountID: r.account, ActorKind: app.ActorOperator, ActorID: r.actor,
		Action: r.action, Outcome: outcome, Details: details}); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return nil
}

// reason is why a run failed, for its audit entry.
func reason(ctx context.Context, err error) string {
	for _, r := range []struct {
		err  error
		text string
	}{
		{app.ErrCommitUnknown, "outcome unknown"},
		{app.ErrNotParked, "not parked"},
		{ErrOpenTransaction, "a transaction from before the run is open"},
		{app.ErrIndexUnreadable, "values that cannot be opened"},
		{ErrKeyNotUsable, "key not active or next"},
		{app.ErrAccountUnknown, "no such account"},
		{app.ErrAccountNotDeleted, "account not deleted"},
		{ErrKeyNotActive, "key not active"},
		{ErrStillSealing, "values left under another key"},
		{app.ErrServiceRunning, "the service is running"},
		{app.ErrIndexConflict, "two accounts hold one identifier"},
		{ErrUnreadable, "values that cannot be opened"},
	} {
		if errors.Is(err, r.err) {
			return r.text
		}
	}
	if ctx.Err() != nil {
		return "interrupted"
	}
	return "failed"
}

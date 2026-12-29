package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"

	"github.com/arafat-hasan/auth1/internal/domain"
)

// auditCounter counts the entries written.
type auditCounter struct{ n int }

func (a *auditCounter) Write(context.Context, AuditEntry) error { a.n++; return nil }

// TestRefusalAudited: every helper that answers a step audits a refusal, a spent SMS budget
// included, and returns a failure unaudited, keeping its code and retry time: no database
// connection in time, no hashing slot, or any error of a store (R-5).
func TestRefusalAudited(t *testing.T) {
	t.Parallel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for name, tt := range map[string]struct {
		err     error
		audited int
	}{
		"refusal":             {challengeClosed(), 1},
		"SMS budget spent":    {smsBudgetSpent(1), 1},
		"no connection":       {fmt.Errorf("find flow: %w: %w", ErrStoreUnavailable, context.DeadlineExceeded), 0},
		"no hashing slot":     {ErrOverloaded, 0},
		"another store error": {errors.New("syntax error"), 0},
	} {
		var a auditCounter
		for helper, fail := range map[string]func(context.Context, AuditEntry, string, error) error{
			"registration": (&Registration{d: RegistrationDeps{Audit: &a, Logger: logger}}).fail,
			"recovery":     (&Recovery{d: RecoveryDeps{Audit: &a, Logger: logger}}).fail,
			"sign-in":      (&SignIn{d: SignInDeps{Audit: &a, Logger: logger}}).fail,
		} {
			a.n = 0
			err := fail(t.Context(), AuditEntry{}, "step", tt.err)
			if !errors.Is(err, tt.err) || a.n != tt.audited {
				t.Errorf("%s, %s: %v with %d audits; want the error with %d", helper, name, err, a.n, tt.audited)
			}
			var want, got *domain.Error
			if errors.As(tt.err, &want) && (!errors.As(err, &got) || got != want) {
				t.Errorf("%s, %s: %v lost its code", helper, name, err)
			}
		}
	}
}

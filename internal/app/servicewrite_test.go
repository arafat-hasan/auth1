package app_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
)

// txAudit records entries, and whether each was written inside the store's transaction.
type txAudit struct {
	store   *idemStore
	entries []app.AuditEntry
	inTx    []bool
	bounded []bool // whether the context had a deadline
	err     error
}

func (a *txAudit) Write(ctx context.Context, e app.AuditEntry) error {
	if a.err != nil {
		return a.err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, bounded := ctx.Deadline()
	a.bounded = append(a.bounded, bounded)
	a.entries, a.inTx = append(a.entries, e), append(a.inTx, a.store.inTx)
	return nil
}

// TestServiceWriteAudits: a refusal, a reused key's and a send limit's included, is audited once, after the
// transaction, with its code only; a success, a replay and a failure are not audited here.
func TestServiceWriteAudits(t *testing.T) {
	t.Parallel()
	id := uuid.New()
	refusal := &domain.Error{Code: domain.CodeStatusTransitionInvalid, Detail: "from a to b"}
	want := func(code domain.Code) []app.AuditEntry {
		return []app.AuditEntry{{AccountID: id, ActorKind: app.ActorService, ActorID: "support", OnBehalf: "staff:1",
			Action: "account.test", Outcome: app.OutcomeFailure, Details: map[string]any{"code": string(code)}}}
	}
	for _, tc := range []struct {
		name    string
		before  bool   // the key is stored already
		hash    string // the request's
		opErr   error
		rollErr error // the savepoint's failure to roll op back
		status  int   // what render gives an error
		want    []app.AuditEntry
		wantErr bool
	}{
		{name: "success", hash: "a"},
		{name: "refusal", hash: "a", opErr: refusal, status: 409, want: want(domain.CodeStatusTransitionInvalid)},
		{name: "replay", before: true, hash: "a", opErr: refusal, status: 409},
		{name: "reused key", before: true, hash: "b", want: want(domain.CodeIdempotencyKeyReused), wantErr: true},
		{name: "send refused", hash: "a", opErr: &domain.Error{Code: domain.CodeResendTooSoon}, status: 429, want: want(domain.CodeResendTooSoon), wantErr: true},
		{name: "send limit", hash: "a", opErr: &domain.Error{Code: domain.CodeRateLimited}, status: 429, want: want(domain.CodeRateLimited), wantErr: true},
		{name: "store failure", hash: "a", opErr: errors.New("database gone"), status: 503, wantErr: true},
		{name: "unavailable", hash: "a", opErr: &domain.Error{Code: domain.CodeUnavailable}, status: 503, wantErr: true},
		{name: "refusal not rolled back", hash: "a", opErr: refusal, rollErr: app.ErrSavepointRollback, status: 409, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newIdemStore()
			store.rollbackErr = tc.rollErr
			req := app.IdempotencyRequest{Caller: "client:support", Key: "k", Hash: hashOf(tc.hash)}
			if tc.before {
				store.committed[idemKey(req)] = app.StoredIdempotency{Hash: hashOf("a"), Response: app.IdempotentResponse{Status: 204}}
			}
			audit := &txAudit{store: store}
			resp, err := app.RunServiceWrite(t.Context(), newIdempotency(t, store), audit, slog.New(slog.DiscardHandler),
				app.ServiceWrite{Caller: app.ServiceCaller{ID: "support", Actor: "staff:1"}, Request: req}, "account.test", id,
				func(context.Context) error { return tc.opErr },
				func(err error) (app.IdempotentResponse, error) {
					status := 204
					if err != nil {
						status = tc.status
					}
					return app.IdempotentResponse{Status: status}, nil
				})
			if (err != nil) != tc.wantErr {
				t.Fatalf("run = %v, %v; want an error: %t", resp, err, tc.wantErr)
			}
			if diff := cmp.Diff(tc.want, audit.entries, cmpopts.EquateEmpty(), cmpopts.EquateComparable(app.AuditEntry{}.IP)); diff != "" {
				t.Errorf("audit (-want +got):\n%s", diff)
			}
			for _, in := range audit.inTx {
				if in {
					t.Error("a refusal was audited inside the transaction, which may roll it back")
				}
			}
		})
	}
}

// TestServiceWriteAuditsAfterHangUp: a caller that hangs up once its refusal is stored does not lose
// the entry, which no retry would write, a replay not being audited; the write is bounded instead.
func TestServiceWriteAuditsAfterHangUp(t *testing.T) {
	t.Parallel()
	ctx, hangUp := context.WithCancel(t.Context())
	store := newIdemStore()
	audit := &txAudit{store: store}
	resp, err := app.RunServiceWrite(ctx, newIdempotency(t, store), audit, slog.New(slog.DiscardHandler),
		app.ServiceWrite{Caller: app.ServiceCaller{ID: "support"}, Request: reqA}, "account.test", uuid.New(),
		func(context.Context) error { return statusConflict },
		func(error) (app.IdempotentResponse, error) {
			hangUp()
			return app.IdempotentResponse{Status: 409}, nil
		})
	if err != nil || resp.Status != 409 || len(audit.entries) != 1 || !audit.bounded[0] {
		t.Errorf("run = %v, %v, audited %v, bounded %v; want the 409 and one bounded entry", resp, err, audit.entries, audit.bounded)
	}
}

// TestServiceWriteCaller: a write whose caller is missing, or is not the one its key belongs to, is
// a fault of the handler: nothing runs.
func TestServiceWriteCaller(t *testing.T) {
	t.Parallel()
	for name, w := range map[string]app.ServiceWrite{
		"no caller":      {Request: reqA},
		"another caller": {Caller: app.ServiceCaller{ID: "billing"}, Request: reqA},
		"auth1 itself":   {Caller: app.ServiceCaller{ID: "system"}, Request: app.IdempotencyRequest{Caller: "system", Key: "k", Hash: hashOf("a")}},
		"no request":     {Caller: app.ServiceCaller{ID: "support"}},
	} {
		store, ran := newIdemStore(), false
		_, err := app.RunServiceWrite(t.Context(), newIdempotency(t, store), &txAudit{store: store}, slog.New(slog.DiscardHandler),
			w, "account.test", uuid.New(), func(context.Context) error { ran = true; return nil },
			func(error) (app.IdempotentResponse, error) { return app.IdempotentResponse{Status: 204}, nil })
		if de := (*domain.Error)(nil); err == nil || errors.As(err, &de) || ran || store.claims != 0 {
			t.Errorf("%s: run = %v, op ran %t, %d claims; want a fault and nothing run", name, err, ran, store.claims)
		}
	}
}

// TestServiceWriteAuditLost: a refusal whose entry cannot be written is logged, and answers.
func TestServiceWriteAuditLost(t *testing.T) {
	t.Parallel()
	store, logs := newIdemStore(), &bytes.Buffer{}
	resp, err := app.RunServiceWrite(t.Context(), newIdempotency(t, store), &txAudit{store: store, err: errors.New("audit gone")},
		slog.New(slog.NewTextHandler(logs, nil)), app.ServiceWrite{Caller: app.ServiceCaller{ID: "support"}, Request: reqA},
		"account.test", uuid.New(), func(context.Context) error { return statusConflict },
		func(error) (app.IdempotentResponse, error) { return app.IdempotentResponse{Status: 409}, nil })
	if err != nil || resp.Status != 409 {
		t.Errorf("run = %v, %v; want the 409", resp, err)
	}
	if !strings.Contains(logs.String(), "audit write failed") || !strings.Contains(logs.String(), "caller=support") || strings.Contains(logs.String(), reqA.Key) {
		t.Errorf("logs %q, want the lost entry and no key", logs)
	}
}

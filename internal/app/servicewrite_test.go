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
	err     error
}

func (a *txAudit) Write(_ context.Context, e app.AuditEntry) error {
	if a.err != nil {
		return a.err
	}
	a.entries, a.inTx = append(a.entries, e), append(a.inTx, a.store.inTx)
	return nil
}

// TestServiceWriteAudits: a refusal, a reused key included, is audited once, after the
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
		status  int // what render gives an error
		want    []app.AuditEntry
		wantErr bool
	}{
		{name: "success", hash: "a"},
		{name: "refusal", hash: "a", opErr: refusal, status: 409, want: want(domain.CodeStatusTransitionInvalid)},
		{name: "replay", before: true, hash: "a", opErr: refusal, status: 409},
		{name: "reused key", before: true, hash: "b", want: want(domain.CodeIdempotencyKeyReused), wantErr: true},
		{name: "store failure", hash: "a", opErr: errors.New("database gone"), status: 503, wantErr: true},
		{name: "unavailable", hash: "a", opErr: &domain.Error{Code: domain.CodeUnavailable}, status: 503, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newIdemStore()
			req := app.IdempotencyRequest{Caller: "client:support", Key: "k", Hash: hashOf(tc.hash)}
			if tc.before {
				store.committed[idemKey(req)] = app.StoredIdempotency{Hash: hashOf("a"), Response: app.IdempotentResponse{Status: 204}}
			}
			audit := &txAudit{store: store}
			resp, err := app.RunServiceWrite(t.Context(), newIdempotency(t, store), audit, slog.New(slog.DiscardHandler),
				app.ServiceWrite{Caller: app.ServiceCaller{ID: "support", Actor: "staff:1"}, Request: req}, "account.test", id,
				func(context.Context) error { return tc.opErr },
				func(err error) (app.IdempotentResponse, error) {
					if err != nil {
						return app.IdempotentResponse{Status: tc.status}, nil
					}
					return app.IdempotentResponse{Status: 204}, nil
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
	if !strings.Contains(logs.String(), "audit write failed") || strings.Contains(logs.String(), reqA.Key) {
		t.Errorf("logs %q, want the lost entry and no key", logs)
	}
}

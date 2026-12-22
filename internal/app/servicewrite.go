package app

import (
	"context"
	"errors"
	"log/slog"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
)

// ServiceWrite is who makes an account-control write (TDD-05 §6), and under which
// Idempotency-Key.
type ServiceWrite struct {
	Caller  ServiceCaller
	Request IdempotencyRequest
}

// entry is the success entry of the write, which the operation writes in its transaction.
func (w ServiceWrite) entry(action string, accountID uuid.UUID, details map[string]any) AuditEntry {
	return AuditEntry{AccountID: accountID, ActorKind: ActorService, ActorID: w.Caller.ID, OnBehalf: w.Caller.Actor,
		Action: action, Outcome: OutcomeSuccess, Details: details}
}

// RenderRecord turns an operation's result into the response to store and send: the account's
// directory record, or the refusal.
type RenderRecord func(DirectoryRecord, error) (IdempotentResponse, error)

// RenderEmpty is RenderRecord for an operation that answers no body.
type RenderEmpty func(error) (IdempotentResponse, error)

// serviceWrites runs the service write operations: every use case of TDD-05 §6 goes through run.
type serviceWrites struct {
	idem   *Idempotency
	audit  AuditWriter
	logger *slog.Logger
}

// run runs op once for w's key (Idempotency.Run) and returns the response to send. op is the whole
// operation: it locks the account first, writes its change with its events, notice and success
// entry, and reads its answer last. A refusal, op's or a reused key's, is audited here, after the
// transaction, with accountID (uuid.Nil: none) and its code only. A replay and a failure are not
// audited: the first changed nothing, the second may be retried.
func (s *serviceWrites) run(ctx context.Context, w ServiceWrite, action string, accountID uuid.UUID,
	op func(ctx context.Context) error, render func(error) (IdempotentResponse, error),
) (IdempotentResponse, error) {
	var refusal error
	resp, err := s.idem.Run(ctx, w.Request, func(ctx context.Context) error {
		refusal = op(ctx)
		return refusal
	}, render)
	switch {
	case err == nil && refusal != nil: // stored and answered as a 4xx
		s.refused(ctx, w, action, accountID, refusal)
	case hasCode(err, domain.CodeIdempotencyKeyReused):
		s.refused(ctx, w, action, accountID, err)
	}
	return resp, err
}

// refused audits a refusal. An entry that cannot be written is logged: the refusal is decided, and
// stored, already.
func (s *serviceWrites) refused(ctx context.Context, w ServiceWrite, action string, accountID uuid.UUID, refusal error) {
	var de *domain.Error
	if !errors.As(refusal, &de) {
		return
	}
	e := w.entry(action, accountID, map[string]any{"code": string(de.Code)})
	e.Outcome = OutcomeFailure
	if err := s.audit.Write(ctx, e); err != nil {
		s.logger.LogAttrs(ctx, slog.LevelError, "audit write failed", slog.String("action", action),
			slog.String("code", string(de.Code)), slog.String("account_id", accountID.String()),
			slog.String("error", err.Error()))
	}
}

package app

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
)

// refusalAuditTimeout bounds the audit of a refusal, which outlives the request.
const refusalAuditTimeout = 5 * time.Second

// ServiceWrite is who makes an account-control write (TDD-05 §6), and under which
// Idempotency-Key. It is for service callers only, and the key must be the Caller's own.
type ServiceWrite struct {
	Caller  ServiceCaller
	Request IdempotencyRequest
}

// check refuses a write whose caller is missing or is not the one its key belongs to: a fault of
// the handler, which would record the write as nobody's or another's.
func (w ServiceWrite) check() error {
	if _, id, _ := strings.Cut(w.Request.Caller, ":"); w.Caller.ID == "" || id != w.Caller.ID {
		return errors.New("service write: the caller is missing or is not the idempotency key's")
	}
	return nil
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
// entry, and last reads its answer, if it has one. A refusal, op's or a reused key's, is audited
// here, after the transaction, with accountID (uuid.Nil: none) and its code only. So is one by the
// send limits (RESEND_TOO_SOON, RATE_LIMITED), though it is stored nowhere and leaves the key free:
// each request it refuses has its entry. A replay and a failure are not audited: the first changed
// nothing, the second may be retried.
func (s *serviceWrites) run(ctx context.Context, w ServiceWrite, action string, accountID uuid.UUID,
	op func(ctx context.Context) error, render func(error) (IdempotentResponse, error),
) (IdempotentResponse, error) {
	if err := w.check(); err != nil {
		return IdempotentResponse{}, err
	}
	var refusal error
	resp, err := s.idem.Run(ctx, w.Request, func(ctx context.Context) error {
		refusal = op(ctx)
		return refusal
	}, render)
	switch {
	case err == nil && refusal != nil: // stored and answered as a 4xx
		s.refused(ctx, w, action, accountID, refusal)
	case hasCode(err, domain.CodeIdempotencyKeyReused, domain.CodeResendTooSoon, domain.CodeRateLimited):
		s.refused(ctx, w, action, accountID, err)
	}
	return resp, err
}

// refused audits a refusal, even if the caller has hung up: a stored one is only replayed by a
// retry, which would not audit it. An entry that cannot be written is logged, and the refusal
// stands.
func (s *serviceWrites) refused(ctx context.Context, w ServiceWrite, action string, accountID uuid.UUID, refusal error) {
	var de *domain.Error
	if !errors.As(refusal, &de) {
		return
	}
	e := w.entry(action, accountID, map[string]any{"code": string(de.Code)})
	e.Outcome = OutcomeFailure
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refusalAuditTimeout)
	defer cancel()
	if err := s.audit.Write(actx, e); err != nil {
		s.logger.LogAttrs(ctx, slog.LevelError, "audit write failed", slog.String("action", action),
			slog.String("caller", w.Caller.ID),
			slog.String("code", string(de.Code)), slog.String("account_id", accountID.String()),
			slog.String("error", err.Error()))
	}
}

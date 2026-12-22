package app

import (
	"context"
	"log/slog"

	"github.com/google/uuid"
)

// RunServiceWrite runs op through serviceWrites, for the tests.
func RunServiceWrite(ctx context.Context, idem *Idempotency, audit AuditWriter, logger *slog.Logger, w ServiceWrite,
	action string, accountID uuid.UUID, op func(ctx context.Context) error,
	render func(error) (IdempotentResponse, error),
) (IdempotentResponse, error) {
	s := serviceWrites{idem: idem, audit: audit, logger: logger}
	return s.run(ctx, w, action, accountID, op, render)
}

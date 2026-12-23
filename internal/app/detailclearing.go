package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// DetailClearingJob is the detail-clearing job's name: its metric label and log field (TDD-08 §7).
const DetailClearingJob = "audit-detail-clearing"

// clearBatch is the rows per batch of the detail clearing.
const clearBatch = 500

// DetailStore clears the client details past retention, a batch at a time, as PurgeStore deletes.
type DetailStore interface {
	// ClearAuditDetails nulls ip and user_agent of audit rows, and nothing else (I-11).
	ClearAuditDetails(ctx context.Context, olderThan time.Duration, limit int) (int, error)
	// ClearSessionUserAgents nulls user_agent of the sessions last used before the cut-off.
	ClearSessionUserAgents(ctx context.Context, olderThan time.Duration, limit int) (int, error)
}

// DetailClearing is the leader-elected job that clears the IP addresses and user agents kept past
// retention.audit_client_details (TDD-01 §5). A row is cleared once and then no longer matches, so
// two leaders that briefly overlap do no harm.
type DetailClearing struct {
	uow    UnitOfWork
	kinds  []retentionKind
	logger *slog.Logger
}

// NewDetailClearing returns the job, or an error for a missing dependency or a window not above 0.
func NewDetailClearing(uow UnitOfWork, store DetailStore, window time.Duration, logger *slog.Logger) (*DetailClearing, error) {
	switch {
	case uow == nil:
		return nil, errors.New("detail clearing: no unit of work")
	case store == nil:
		return nil, errors.New("detail clearing: no store")
	case logger == nil:
		return nil, errors.New("detail clearing: no logger")
	case window <= 0:
		return nil, fmt.Errorf("detail clearing: details kept for %v, want above 0", window)
	}
	return &DetailClearing{uow: uow, logger: logger, kinds: []retentionKind{
		{"audit rows", store.ClearAuditDetails, window, clearBatch},
		{"session user agents", store.ClearSessionUserAgents, window, clearBatch},
	}}, nil
}

// Run clears what is past the window, as Purge.Run deletes.
func (j *DetailClearing) Run(ctx context.Context) error {
	return runRetention(ctx, j.uow, j.kinds, j.logger, DetailClearingJob, "client details cleared")
}

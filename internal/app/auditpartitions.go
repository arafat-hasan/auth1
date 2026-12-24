package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
)

// AuditPartitionsJob is the partition job's name: its metric label and log field (TDD-08 §7).
const AuditPartitionsJob = "audit-partitions"

// auditPartitionsAhead is how many months after this one have a partition. An audit row with no
// partition cannot be written, and the request it belongs to then fails, so the job has a month or
// more of hourly runs to recover from a failure.
const auditPartitionsAhead = 2

// PartitionStore creates the monthly partitions of the audit table.
type PartitionStore interface {
	// CreateAuditPartitions creates, in the caller's transaction, the partitions missing for this
	// month and the next months, UTC, and returns how many.
	CreateAuditPartitions(ctx context.Context, months int) (int, error)
}

// AuditPartitions is the leader-elected job that creates the audit partitions ahead of time
// (TDD-01 §4). One that exists is left alone, so two leaders that briefly overlap do no harm.
type AuditPartitions struct {
	uow    UnitOfWork
	store  PartitionStore
	logger *slog.Logger
}

// NewAuditPartitions returns the job, or an error for a missing dependency.
func NewAuditPartitions(uow UnitOfWork, store PartitionStore, logger *slog.Logger) (*AuditPartitions, error) {
	switch {
	case uow == nil:
		return nil, errors.New("audit partitions: no unit of work")
	case store == nil:
		return nil, errors.New("audit partitions: no store")
	case logger == nil:
		return nil, errors.New("audit partitions: no logger")
	}
	return &AuditPartitions{uow: uow, store: store, logger: logger}, nil
}

// Run creates the partitions that are missing.
func (j *AuditPartitions) Run(ctx context.Context) error {
	var n int
	if err := j.uow.Do(ctx, func(ctx context.Context) error {
		var err error
		n, err = j.store.CreateAuditPartitions(ctx, auditPartitionsAhead)
		return err
	}); err != nil {
		return fmt.Errorf("%s: %w", AuditPartitionsJob, err)
	}
	if n > 0 {
		j.logger.LogAttrs(ctx, slog.LevelInfo, "audit partitions created", slog.String("job", AuditPartitionsJob), slog.Int("count", n))
	}
	return nil
}

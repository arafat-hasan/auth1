package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// SuccessorErasureJob is the successor-erasure job's name: its metric label and log field
// (TDD-08 §7).
const SuccessorErasureJob = "successor-erasure"

// SuccessorEraser is the part of Sessions the successor-erasure job uses.
type SuccessorEraser interface {
	// EraseSuccessors removes the successor's value from every token rotated more than grace
	// ago and returns how many.
	EraseSuccessors(ctx context.Context, grace time.Duration) (int64, error)
}

// SuccessorErasure is the leader-elected job of TDD-04 §3 (I-13): it erases the raw value of
// every refresh successor rotated more than refresh_reuse_grace ago. The refresh path ignores a
// stored successor past the window anyway, so the job's timing never widens it. One statement,
// judged by the database's now(), so two briefly overlapping leaders erase nothing twice.
type SuccessorErasure struct {
	store  SuccessorEraser
	grace  time.Duration
	logger *slog.Logger
}

// NewSuccessorErasure returns the job, or an error for a missing dependency or a grace outside
// (0, MaxRefreshReuseGrace].
func NewSuccessorErasure(store SuccessorEraser, grace time.Duration, logger *slog.Logger) (*SuccessorErasure, error) {
	switch {
	case store == nil:
		return nil, errors.New("successor erasure: no store")
	case logger == nil:
		return nil, errors.New("successor erasure: no logger")
	case grace <= 0 || grace > MaxRefreshReuseGrace:
		return nil, fmt.Errorf("successor erasure: grace %v is not in (0, %v]", grace, MaxRefreshReuseGrace)
	}
	return &SuccessorErasure{store: store, grace: grace, logger: logger}, nil
}

// Run erases the successors past the window once.
func (j *SuccessorErasure) Run(ctx context.Context) error {
	n, err := j.store.EraseSuccessors(ctx, j.grace)
	if err != nil {
		return fmt.Errorf("%s: %w", SuccessorErasureJob, err)
	}
	if n > 0 {
		j.logger.LogAttrs(ctx, slog.LevelDebug, "successors erased", slog.String("job", SuccessorErasureJob), slog.Int64("count", n))
	}
	return nil
}

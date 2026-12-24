package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// retentionKind is one kind of row that a retention job deletes or clears, limit at a time.
type retentionKind struct {
	name      string
	take      func(ctx context.Context, olderThan time.Duration, limit int) (int, error)
	olderThan time.Duration
	limit     int
}

// runRetention takes each kind in batches, a transaction each, until one comes back short, and
// logs msg with the number of rows of each kind that had any. A kind that fails fails the run,
// but the others still run, and it is logged at once, since the scheduler drops the error of a run
// that is cancelled later; a context that ends stops the run after the batch in hand, and is no
// success.
func runRetention(ctx context.Context, uow UnitOfWork, kinds []retentionKind, logger *slog.Logger, job, msg string) error {
	var errs []error
	for _, k := range kinds {
		if ctx.Err() != nil {
			break
		}
		total := 0
		err := drain(ctx, k.limit, func(ctx context.Context, limit int) (int, error) {
			n := 0
			if err := uow.Do(ctx, func(ctx context.Context) error {
				var err error
				n, err = k.take(ctx, k.olderThan, limit)
				return err
			}); err != nil {
				return 0, err
			}
			total += n
			return n, nil
		})
		if total > 0 {
			logger.LogAttrs(ctx, slog.LevelInfo, msg, slog.String("job", job), slog.String("kind", k.name), slog.Int("count", total))
		}
		if err != nil {
			if ctx.Err() == nil {
				logger.LogAttrs(ctx, slog.LevelError, "retention kind failed", slog.String("job", job), slog.String("kind", k.name),
					slog.String("error", err.Error()))
			}
			errs = append(errs, fmt.Errorf("%s: %w", k.name, err))
		}
	}
	if err := errors.Join(append(errs, ctx.Err())...); err != nil {
		return fmt.Errorf("%s: %w", job, err)
	}
	return nil
}

package postgres

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/arafat-hasan/auth1/internal/app"
)

// skippedByOperator is the last_error of a row an operator skipped (TDD-06 §3.1).
const skippedByOperator = "skipped by operator"

// ParkedOutbox implements app.ParkedOutbox on the outbox table. Retry and Skip are each one
// conditional statement, so a row a relay holds (pending, leased) or has finished is never
// touched; inside UnitOfWork.Do they join the transaction.
type ParkedOutbox struct {
	db *bun.DB
}

// NewParkedOutbox returns the operator's view of the outbox on db.
func NewParkedOutbox(db *bun.DB) *ParkedOutbox {
	return &ParkedOutbox{db: db}
}

// parkedRow is a parked row as the statements return it: never its body.
type parkedRow struct {
	ID          uuid.UUID      `bun:"id"`
	Destination string         `bun:"destination"`
	Type        string         `bun:"type"`
	Subject     uuid.NullUUID  `bun:"subject"`
	Attempts    int            `bun:"attempts"`
	ParkedAt    time.Time      `bun:"parked_at"`
	LastError   sql.NullString `bun:"last_error"`
}

func (r parkedRow) row() app.ParkedRow {
	return app.ParkedRow{
		ID: r.ID, Destination: r.Destination, Type: r.Type, Subject: r.Subject.UUID,
		Attempts: r.Attempts, ParkedAt: r.ParkedAt.UTC(), LastError: r.LastError.String,
	}
}

// ListParked implements app.ParkedOutbox. Its WHERE clause is the partial index outbox_parked's.
func (o *ParkedOutbox) ListParked(ctx context.Context, limit int) ([]app.ParkedRow, error) {
	var rows []parkedRow
	if err := Conn(ctx, o.db).NewRaw(`
		SELECT id, destination, type, subject, attempts, parked_at, last_error FROM outbox
		WHERE parked_at IS NOT NULL AND published_at IS NULL
		ORDER BY parked_at, id
		LIMIT ?`, limit).Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("list parked rows: %w", err)
	}
	out := make([]app.ParkedRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.row())
	}
	return out, nil
}

// Retry implements app.ParkedOutbox.
func (o *ParkedOutbox) Retry(ctx context.Context, id uuid.UUID) (app.ParkedRow, error) {
	return o.update(ctx, id, "parked_at = NULL, attempts = 0, next_attempt_at = now()")
}

// Skip implements app.ParkedOutbox.
func (o *ParkedOutbox) Skip(ctx context.Context, id uuid.UUID) (app.ParkedRow, error) {
	return o.update(ctx, id, "published_at = now(), last_error = ?", skippedByOperator)
}

// update applies set to the row only while it is parked, and returns the row as it was.
func (o *ParkedOutbox) update(ctx context.Context, id uuid.UUID, set string, setArgs ...any) (app.ParkedRow, error) {
	var rows []parkedRow
	if err := Conn(ctx, o.db).NewRaw(`
		WITH old AS (
			SELECT id, destination, type, subject, attempts, parked_at, last_error FROM outbox
			WHERE id = ? AND parked_at IS NOT NULL AND published_at IS NULL
			FOR UPDATE
		), changed AS (
			UPDATE outbox SET `+set+` FROM old WHERE outbox.id = old.id RETURNING outbox.id
		)
		SELECT old.* FROM old JOIN changed USING (id)`, append([]any{id}, setArgs...)...).Scan(ctx, &rows); err != nil {
		return app.ParkedRow{}, fmt.Errorf("update parked row: %w", err)
	}
	if len(rows) == 0 {
		return app.ParkedRow{}, fmt.Errorf("row %s: %w", id, app.ErrNotParked)
	}
	return rows[0].row(), nil
}

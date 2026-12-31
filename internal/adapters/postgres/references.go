package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// challengeOpen is rule 2's condition on the challenges row c (TDD-06 §6), on the database's clock.
const challengeOpen = `c.closed_at IS NULL AND c.expires_at > now() AND c.attempts < c.max_attempts`

// DeliveryReferences implements app.ResolverStore (TDD-06 §6). Each method is one statement that
// decides whether the value is open and returns it together, so it takes no lock and writes
// nothing (I-15), and cannot conflict with the lock order of the flows (G-5).
type DeliveryReferences struct {
	db     *bun.DB
	fc     app.FieldCrypto
	logger *slog.Logger
}

// NewDeliveryReferences returns the resolver's store on db, opening values with fc and logging to
// logger.
func NewDeliveryReferences(db *bun.DB, fc app.FieldCrypto, logger *slog.Logger) *DeliveryReferences {
	return &DeliveryReferences{db: db, fc: fc, logger: logger}
}

// Request implements app.ResolverStore through the index outbox_delivery_request. A row whose body
// is not a delivery request is not found, since auth1 cannot have sent it, and is logged by its row
// id, never its body.
func (r *DeliveryReferences) Request(ctx context.Context, requestID string) (app.DeliveryRow, bool, error) {
	const op = "find delivery request"
	if strings.Contains(requestID, "\x00") {
		return app.DeliveryRow{}, false, nil // no text in PostgreSQL holds one
	}
	var (
		id      uuid.UUID
		subject uuid.NullUUID
		body    string
	)
	err := Conn(ctx, r.db).QueryRowContext(ctx, `
		SELECT id, subject, body::text FROM outbox
		WHERE destination = 'delivery' AND body->>'request_id' = ?`, requestID).Scan(&id, &subject, &body)
	if errors.Is(err, sql.ErrNoRows) {
		return app.DeliveryRow{}, false, nil
	}
	if err != nil {
		return app.DeliveryRow{}, false, failure(ctx, op, err)
	}
	if req, _, derr := decodeDelivery(body); derr == nil {
		return app.DeliveryRow{ID: id, AccountID: subject.UUID, Request: req}, true, nil
	}
	r.logger.LogAttrs(ctx, slog.LevelError, "resolver: delivery row body is not a delivery request",
		slog.String("outbox_id", id.String()))
	return app.DeliveryRow{}, false, nil
}

// ChallengeSecret implements app.ResolverStore.
func (r *DeliveryReferences) ChallengeSecret(ctx context.Context, id uuid.UUID) (app.OpenSecret, bool, error) {
	const op = "read challenge secret"
	var (
		sealed   []byte
		purpose  string
		clientID string
	)
	err := Conn(ctx, r.db).QueryRowContext(ctx, `
		SELECT c.secret, c.purpose, f.client_id FROM challenges c JOIN flows f ON f.id = c.flow_id
		WHERE c.id = ? AND c.secret IS NOT NULL AND `+challengeOpen, id).Scan(&sealed, &purpose, &clientID)
	if errors.Is(err, sql.ErrNoRows) {
		return app.OpenSecret{}, false, nil
	}
	if err != nil {
		return app.OpenSecret{}, false, failure(ctx, op, err)
	}
	v, err := r.fc.Open(app.NewPlace(tableChallenges, "secret", id), sealed)
	if err != nil {
		return app.OpenSecret{}, false, fmt.Errorf("%s: %w", op, err)
	}
	return app.OpenSecret{Value: string(v), Purpose: flow.Purpose(purpose), ClientID: clientID}, true, nil
}

// ChallengeTarget implements app.ResolverStore.
func (r *DeliveryReferences) ChallengeTarget(ctx context.Context, id uuid.UUID) (string, bool, error) {
	return r.open(ctx, "read challenge target", app.NewPlace(tableChallenges, "target_value", id), `
		SELECT c.target_value FROM challenges c
		WHERE c.id = ? AND c.target_value IS NOT NULL AND `+challengeOpen, id)
}

// Identifier implements app.ResolverStore.
func (r *DeliveryReferences) Identifier(ctx context.Context, id uuid.UUID, retiredWithin time.Duration) (string, bool, error) {
	return r.open(ctx, "read identifier", app.NewPlace(tableIdentifiers, "value", id), `
		SELECT value FROM identifiers
		WHERE id = ? AND (retired_at IS NULL OR (? > 0 AND retired_at > now() - ? * interval '1 microsecond'))`,
		id, retiredWithin.Microseconds(), retiredWithin.Microseconds())
}

// DisplayName implements app.ResolverStore.
func (r *DeliveryReferences) DisplayName(ctx context.Context, accountID uuid.UUID) (string, bool, error) {
	return r.open(ctx, "read display name", app.NewPlace(tableAccounts, "display_name", accountID), `
		SELECT display_name FROM accounts WHERE id = ? AND status <> 'deleted'`, accountID)
}

// open runs query for one sealed value and opens it at place; no row is not found.
func (r *DeliveryReferences) open(ctx context.Context, op string, place app.Place, query string, args ...any) (string, bool, error) {
	var sealed []byte
	err := Conn(ctx, r.db).QueryRowContext(ctx, query, args...).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, failure(ctx, op, err)
	}
	v, err := r.fc.Open(place, sealed)
	if err != nil {
		return "", false, fmt.Errorf("%s: %w", op, err)
	}
	return string(v), true, nil
}

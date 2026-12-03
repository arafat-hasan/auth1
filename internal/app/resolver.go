package app

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// OpenSecret is an open challenge's secret, an OTP or a link token, with what the resolver needs
// to build a link from it: the challenge's purpose and the client of its flow.
type OpenSecret struct {
	Value    string
	Purpose  flow.Purpose
	ClientID string
}

// ResolverStore reads what the resolver hands out (TDD-06 §6). Every method is one read: it takes
// no lock and writes nothing (I-15), and every time it compares is the store's. A value that is
// not there, or no longer open, is found false with no error.
type ResolverStore interface {
	// Request returns the delivery row whose request id is requestID (rule 1).
	Request(ctx context.Context, requestID string) (DeliveryRow, bool, error)
	// ChallengeSecret returns the secret of challenge id while it is open (rule 2).
	ChallengeSecret(ctx context.Context, id uuid.UUID) (OpenSecret, bool, error)
	// ChallengeTarget returns the target value of challenge id while it is open (rule 2).
	ChallengeTarget(ctx context.Context, id uuid.UUID) (string, bool, error)
	// Identifier returns the value of identifier id while it is current or, when retiredWithin is
	// above 0, retired less than retiredWithin ago (rule 3).
	Identifier(ctx context.Context, id uuid.UUID, retiredWithin time.Duration) (string, bool, error)
	// DisplayName returns the display name of account id unless it is deleted (rule 4).
	DisplayName(ctx context.Context, accountID uuid.UUID) (string, bool, error)
}

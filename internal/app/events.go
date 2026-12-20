package app

import (
	"slices"

	"github.com/google/uuid"
)

// The lifecycle event types (api/asyncapi.yaml, TDD-06 §4).
const (
	EventRegistered          = "account.registered"
	EventIdentifierVerified  = "account.identifier_verified"
	EventIdentifierChanged   = "account.identifier_changed"
	EventProfileUpdated      = "account.profile_updated"
	EventPasswordChanged     = "account.password_changed"
	EventPasswordReset       = "account.password_reset"
	EventMFAEnrolled         = "account.mfa_enrolled"
	EventMFARemoved          = "account.mfa_removed"
	EventMFAReset            = "account.mfa_reset"
	EventStatusChanged       = "account.status_changed"
	EventRolesChanged        = "account.roles_changed"
	EventSessionsRevoked     = "account.sessions_revoked"
	EventRegistrationExpired = "account.registration_expired"
	EventDeleted             = "account.deleted"
)

// eventCatalogue is the data version of each event type's data, the CloudEvent's dataversion
// (TDD-06 §4). A type's data changes incompatibly only under a new version, with its own message
// in api/asyncapi.yaml (test/contract keeps the two in step).
var eventCatalogue = map[string]int{
	EventRegistered:          1,
	EventIdentifierVerified:  1,
	EventIdentifierChanged:   1,
	EventProfileUpdated:      1,
	EventPasswordChanged:     1,
	EventPasswordReset:       1,
	EventMFAEnrolled:         1,
	EventMFARemoved:          1,
	EventMFAReset:            1,
	EventStatusChanged:       1,
	EventRolesChanged:        1,
	EventSessionsRevoked:     1,
	EventRegistrationExpired: 1,
	EventDeleted:             1,
}

// EventDataVersion returns the data version of eventType; false when the type is not in the
// catalogue.
func EventDataVersion(eventType string) (int, bool) {
	v, ok := eventCatalogue[eventType]
	return v, ok
}

// EventTypes returns every event type of the catalogue, sorted.
func EventTypes() []string {
	out := make([]string, 0, len(eventCatalogue))
	for t := range eventCatalogue {
		out = append(out, t)
	}
	slices.Sort(out)
	return out
}

// EventActor is who caused a change, as the contract's Actor. Its kind is account, service,
// operator or system, never anonymous: build it with AccountActor (and its siblings as they come).
type EventActor struct {
	Kind       ActorKind `json:"kind"`
	ID         string    `json:"id,omitempty"`
	OnBehalfOf string    `json:"on_behalf_of,omitempty"`
}

// AccountActor is the account id acting for itself.
func AccountActor(id uuid.UUID) EventActor {
	return EventActor{Kind: ActorAccount, ID: id.String()}
}

// SystemActor is auth1 acting through one of its jobs, the job's name as its id (TDD-08 §7).
func SystemActor(job string) EventActor {
	return EventActor{Kind: ActorSystem, ID: job}
}

// IdentifierVerified is the data of account.identifier_verified: an identifier was verified at
// registration, at invitation acceptance or by a resume. It names the identifier, never its value
// (T-9).
type IdentifierVerified struct {
	AccountID      uuid.UUID  `json:"account_id"`
	IdentifierID   uuid.UUID  `json:"identifier_id"`
	IdentifierType string     `json:"identifier_type"`
	Actor          EventActor `json:"actor"`
}

// RegistrationExpired is the data of account.registration_expired: a registration or invitation
// expired before it completed, its pending account's identifiers were released and the account
// deleted (TDD-02 §2.5).
type RegistrationExpired struct {
	AccountID uuid.UUID `json:"account_id"`
	// ClientID is the client the registration started through, or "invitation".
	ClientID string     `json:"client_id"`
	Actor    EventActor `json:"actor"`
}

// PasswordReset is the data of account.password_reset: a password reset completed, every session
// was revoked, and the status and TOTP factor did not change (TDD-02 §6). SecondFactor is the
// proof passed.
type PasswordReset struct {
	AccountID    uuid.UUID   `json:"account_id"`
	SecondFactor ResetFactor `json:"second_factor"`
	Actor        EventActor  `json:"actor"`
}

// ResetFactor is the proof a password reset passed: account.password_reset's second_factor.
type ResetFactor string

// The proofs of a password reset, as account.password_reset names them (TDD-06 §4).
const (
	ResetFactorTOTP         ResetFactor = "totp"
	ResetFactorRecoveryCode ResetFactor = "recovery_code"
	ResetFactorSMS          ResetFactor = "sms"
	ResetFactorNone         ResetFactor = "none"
)

// ResetFactors returns every ResetFactor, for the contract test.
func ResetFactors() []ResetFactor {
	return []ResetFactor{ResetFactorTOTP, ResetFactorRecoveryCode, ResetFactorSMS, ResetFactorNone}
}

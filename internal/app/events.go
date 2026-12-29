package app

import (
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/session"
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

// ServiceActor is the calling service c, acting for the person its Auth1-Actor names, if any.
func ServiceActor(c ServiceCaller) EventActor {
	return EventActor{Kind: ActorService, ID: c.ID, OnBehalfOf: c.Actor}
}

// OperatorActor is the operator name, running a command of the auth1 binary (TDD-08 §1).
func OperatorActor(name string) EventActor {
	return EventActor{Kind: ActorOperator, ID: name}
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

// IdentifierChanged is the data of account.identifier_changed: an email or phone change applied. It
// holds no value (G-6). PreviousIdentifierID, no longer current, is nil when the account had no
// identifier of the type.
type IdentifierChanged struct {
	AccountID            uuid.UUID  `json:"account_id"`
	IdentifierType       string     `json:"identifier_type"`
	IdentifierID         uuid.UUID  `json:"identifier_id"`
	PreviousIdentifierID *uuid.UUID `json:"previous_identifier_id,omitempty"`
	Actor                EventActor `json:"actor"`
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

// ProfileUpdated is the data of account.profile_updated: the account holder changed the fields in
// Changed, in the order "display_name", "locale" (TDD-06 §4). It never carries the values.
type ProfileUpdated struct {
	AccountID uuid.UUID  `json:"account_id"`
	Changed   []string   `json:"changed"`
	Actor     EventActor `json:"actor"`
}

// PasswordChanged is the data of account.password_changed: the account holder changed the password,
// and every other session was revoked (TDD-03 §1.5).
type PasswordChanged struct {
	AccountID uuid.UUID  `json:"account_id"`
	Actor     EventActor `json:"actor"`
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

// Registered is the data of account.registered: a registration or an accepted invitation
// completed, every required identifier verified and the account active with its roles.
type Registered struct {
	AccountID uuid.UUID `json:"account_id"`
	// ClientID is the client the account registered through, or "invitation".
	ClientID string     `json:"client_id"`
	Roles    []string   `json:"roles"`
	Locale   string     `json:"locale"`
	Actor    EventActor `json:"actor"`
}

// MFAEnrolledVia is where a TOTP factor was enrolled, MFAEnrolled.Via.
type MFAEnrolledVia string

// The places.
const (
	MFAEnrolledViaSignIn      MFAEnrolledVia = "sign_in"      // forced, inside a sign-in (TDD-03 §4.1)
	MFAEnrolledViaSelfService MFAEnrolledVia = "self_service" // from /v1/me/totp (TDD-03 §4.2)
)

// MFAEnrolled is the data of account.mfa_enrolled: the account confirmed a TOTP factor. It names
// where, never the secret.
type MFAEnrolled struct {
	AccountID uuid.UUID      `json:"account_id"`
	Via       MFAEnrolledVia `json:"via"`
	Actor     EventActor     `json:"actor"`
}

// MFARemoved is the data of account.mfa_removed: the account holder turned TOTP off, the factor and
// the recovery codes were erased and every other session revoked (TDD-03 §5.4).
type MFARemoved struct {
	AccountID uuid.UUID  `json:"account_id"`
	Actor     EventActor `json:"actor"`
}

// MFAReset is the data of account.mfa_reset: a service erased the account's second factor, on the
// word of the product's support, and revoked every session (TDD-03 §6).
type MFAReset struct {
	AccountID uuid.UUID  `json:"account_id"`
	Actor     EventActor `json:"actor"`
}

// AccountDeleted is the data of account.deleted: a service closed the account, whatever its status
// was; its sessions were revoked, its credentials erased and its identifiers released (TDD-02 §9).
type AccountDeleted struct {
	AccountID uuid.UUID  `json:"account_id"`
	Actor     EventActor `json:"actor"`
}

// StatusChanged is the data of account.status_changed: a service changed the account's status, its
// reason or its until (TDD-05 §6).
type StatusChanged struct {
	AccountID      uuid.UUID      `json:"account_id"`
	Status         account.Status `json:"status"`
	PreviousStatus account.Status `json:"previous_status"`
	ReasonCode     string         `json:"reason_code,omitempty"`
	Until          *time.Time     `json:"until,omitempty"`
	// SessionsRevoked says whether the caller asked for every session to be revoked at once.
	SessionsRevoked bool       `json:"sessions_revoked"`
	Actor           EventActor `json:"actor"`
}

// RolesChanged is the data of account.roles_changed: a service replaced the account's roles. Every
// list is sorted and never nil.
type RolesChanged struct {
	AccountID     uuid.UUID  `json:"account_id"`
	Roles         []string   `json:"roles"`
	PreviousRoles []string   `json:"previous_roles"`
	Added         []string   `json:"added"`
	Removed       []string   `json:"removed"`
	Actor         EventActor `json:"actor"`
}

// SessionsRevoked is the data of account.sessions_revoked: Count sessions, every live one of
// the account, were revoked at once. Reason is service_revoked, status_change, roles_removed or operator.
type SessionsRevoked struct {
	AccountID uuid.UUID            `json:"account_id"`
	Reason    session.RevokeReason `json:"reason"`
	Count     int                  `json:"count"`
	Actor     EventActor           `json:"actor"`
}

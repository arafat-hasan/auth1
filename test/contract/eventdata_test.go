package contract

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/amqp"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/session"
	"github.com/arafat-hasan/auth1/internal/testing/eventtest"
)

// checkEventData wraps data in the CloudEvent the relay publishes and validates it against the
// event type's message in api/asyncapi.yaml.
func checkEventData(t *testing.T, eventType string, accountID uuid.UUID, data any) {
	t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	ver, ok := app.EventDataVersion(eventType)
	if !ok {
		t.Fatalf("%s is not in the catalogue", eventType)
	}
	p, err := amqp.Envelope(app.EventRow{ID: uuid.New(), Type: eventType, AccountID: accountID, AccountVersion: 2,
		Time: time.Now().UTC(), Data: raw}, "/auth1", ver)
	if err != nil {
		t.Fatal(err)
	}
	eventtest.New(t).Check(t, p.Body)
}

// TestRegisteredData checks app.Registered against account.registered v1.
func TestRegisteredData(t *testing.T) {
	t.Parallel()
	id := uuid.New()
	checkEventData(t, app.EventRegistered, id, app.Registered{
		AccountID: id, ClientID: "web", Roles: []string{"user"}, Locale: "en", Actor: app.AccountActor(id),
	})
}

// TestMFAEnrolledData checks app.MFAEnrolled against account.mfa_enrolled v1, for both ways in.
func TestMFAEnrolledData(t *testing.T) {
	t.Parallel()
	id := uuid.New()
	for _, via := range []app.MFAEnrolledVia{app.MFAEnrolledViaSignIn, app.MFAEnrolledViaSelfService} {
		checkEventData(t, app.EventMFAEnrolled, id, app.MFAEnrolled{AccountID: id, Via: via, Actor: app.AccountActor(id)})
	}
}

// TestIdentifierChangedData checks app.IdentifierChanged against account.identifier_changed v1, for
// a changed identifier and an added one, which names no previous.
func TestIdentifierChangedData(t *testing.T) {
	t.Parallel()
	id, previous := uuid.New(), uuid.New()
	for _, prev := range []*uuid.UUID{&previous, nil} {
		checkEventData(t, app.EventIdentifierChanged, id, app.IdentifierChanged{AccountID: id, IdentifierType: "email",
			IdentifierID: uuid.New(), PreviousIdentifierID: prev, Actor: app.AccountActor(id)})
	}
}

// TestMFARemovedData checks app.MFARemoved against account.mfa_removed v1.
func TestMFARemovedData(t *testing.T) {
	t.Parallel()
	id := uuid.New()
	checkEventData(t, app.EventMFARemoved, id, app.MFARemoved{AccountID: id, Actor: app.AccountActor(id)})
}

// serviceActors are a calling service with and without an Auth1-Actor.
var serviceActors = []app.EventActor{
	app.ServiceActor(app.ServiceCaller{ID: "spiffe://cluster.local/ns/test/sa/backoffice"}),
	app.ServiceActor(app.ServiceCaller{ID: "backoffice", Actor: "staff:7f3c"}),
}

// TestStatusChangedData checks app.StatusChanged against account.status_changed v1, with and
// without its optional fields.
func TestStatusChangedData(t *testing.T) {
	t.Parallel()
	id, until := uuid.New(), time.Now().Add(time.Hour).UTC()
	for _, actor := range serviceActors {
		checkEventData(t, app.EventStatusChanged, id, app.StatusChanged{AccountID: id, Status: account.StatusSuspended,
			PreviousStatus: account.StatusActive, ReasonCode: "policy_violation", Until: &until, SessionsRevoked: true, Actor: actor})
		checkEventData(t, app.EventStatusChanged, id, app.StatusChanged{AccountID: id, Status: account.StatusActive,
			PreviousStatus: account.StatusBanned, Actor: actor})
	}
}

// TestRolesChangedData checks app.RolesChanged against account.roles_changed v1; empty sets are
// empty lists, never null.
func TestRolesChangedData(t *testing.T) {
	t.Parallel()
	id := uuid.New()
	for _, actor := range serviceActors {
		checkEventData(t, app.EventRolesChanged, id, app.RolesChanged{AccountID: id, Roles: []string{},
			PreviousRoles: []string{"user"}, Added: []string{}, Removed: []string{"user"}, Actor: actor})
	}
}

// TestSessionsRevokedData checks app.SessionsRevoked against account.sessions_revoked v1, for each
// reason account control gives.
func TestSessionsRevokedData(t *testing.T) {
	t.Parallel()
	id := uuid.New()
	for _, reason := range []session.RevokeReason{session.RevokeServiceRevoked, session.RevokeStatusChange, session.RevokeRolesRemoved} {
		for _, actor := range serviceActors {
			checkEventData(t, app.EventSessionsRevoked, id, app.SessionsRevoked{AccountID: id, Reason: reason, Count: 2, Actor: actor})
		}
	}
}

package contract

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/amqp"
	"github.com/arafat-hasan/auth1/internal/app"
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

package migrations_test

import (
	"testing"

	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
)

// TestOutboxDeliveryRequestUnique checks outbox_delivery_request (000005): a request_id names one
// delivery row, which is how the resolver finds it (TDD-06 §6 rule 1); events are not indexed.
func TestOutboxDeliveryRequestUnique(t *testing.T) {
	t.Parallel()
	db := open(t, pgtest.DSN(t))
	insert := func(destination string, subject, version any, body string) error {
		_, err := db.ExecContext(t.Context(), `
			INSERT INTO outbox (id, destination, subject, account_version, type, body, created_at, next_attempt_at)
			VALUES ($1, $2, $3, $4, 'test.type', $5, now(), now())`, newID(t), destination, subject, version, body)
		return err
	}
	body := `{"request_id": "` + newID(t).String() + `:1"}`
	if err := insert("delivery", nil, nil, body); err != nil {
		t.Fatalf("a delivery: %v", err)
	}
	wantCode(t, insert("delivery", nil, nil, body), uniqueViolation, "outbox_delivery_request")
	if err := insert("event", newID(t), 1, body); err != nil {
		t.Errorf("an event with the same request_id: %v", err)
	}
	if err := insert("delivery", nil, nil, `{"request_id": "`+newID(t).String()+`:2"}`); err != nil {
		t.Errorf("another request: %v", err)
	}
}

package amqp_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	amqp091 "github.com/rabbitmq/amqp091-go"

	"github.com/arafat-hasan/auth1/internal/adapters/amqp"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/testing/eventtest"
)

// exampleRow is the event row an asyncapi.yaml example payload was built from.
func exampleRow(t *testing.T, payload []byte) (app.EventRow, int, map[string]any) {
	t.Helper()
	var ex struct {
		ID             uuid.UUID       `json:"id"`
		Type           string          `json:"type"`
		Subject        uuid.UUID       `json:"subject"`
		Time           time.Time       `json:"time"`
		DataVersion    int             `json:"dataversion"`
		AccountVersion int64           `json:"accountversion"`
		TraceParent    string          `json:"traceparent"`
		TraceState     string          `json:"tracestate"`
		Data           json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(payload, &ex); err != nil {
		t.Fatal(err)
	}
	var whole map[string]any
	if err := json.Unmarshal(payload, &whole); err != nil {
		t.Fatal(err)
	}
	return app.EventRow{
		ID: ex.ID, Type: ex.Type, AccountID: ex.Subject, AccountVersion: ex.AccountVersion,
		Time: ex.Time, Data: ex.Data, TraceParent: ex.TraceParent, TraceState: ex.TraceState,
	}, ex.DataVersion, whole
}

// TestEnvelopeContractExamples rebuilds every message example of api/asyncapi.yaml from the row
// it describes: the body is the example, attribute for attribute, and it validates. This covers a
// valid data for every catalogue type.
func TestEnvelopeContractExamples(t *testing.T) {
	t.Parallel()
	v := eventtest.New(t)
	seen := map[string]bool{}
	for _, payload := range v.Examples() {
		row, version, want := exampleRow(t, payload)
		seen[row.Type] = true
		msg, err := amqp.Envelope(row, "/auth1", version)
		if err != nil {
			t.Fatalf("%s: %v", row.Type, err)
		}
		v.Check(t, msg.Body)
		var got map[string]any
		if err := json.Unmarshal(msg.Body, &got); err != nil {
			t.Fatal(err)
		}
		// The example's time has milliseconds, auth1's microseconds: compare instants.
		gotTime, _ := time.Parse(time.RFC3339Nano, got["time"].(string))
		wantTime, _ := time.Parse(time.RFC3339Nano, want["time"].(string))
		if !gotTime.Equal(wantTime) {
			t.Errorf("%s: time %v, want %v", row.Type, got["time"], want["time"])
		}
		delete(got, "time")
		delete(want, "time")
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s body (-want +got):\n%s", row.Type, diff)
		}
	}
	for _, typ := range app.EventTypes() {
		if !seen[typ] {
			t.Errorf("no example covers %s", typ)
		}
	}
}

// TestEnvelope checks every attribute and AMQP property TDD-06 §4 sets, with the data types app
// emits, with and without trace context.
func TestEnvelope(t *testing.T) {
	t.Parallel()
	v := eventtest.New(t)
	account, identifier := uuid.MustParse("0192f1c4-0000-7000-8000-000000000001"), uuid.MustParse("0192f1c4-0000-7000-8000-000000000002")
	id := uuid.MustParse("0192f1c4-0000-7000-8000-0000000000ff")
	local := time.FixedZone("x", 3600)
	when := time.Date(2026, 10, 26, 10, 30, 0, 123456000, local)
	mustJSON := func(x any) json.RawMessage {
		b, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	tests := []struct {
		name        string
		row         app.EventRow
		wantExtra   map[string]any
		wantDataKey string
	}{
		{
			name: "identifier verified, traced",
			row: app.EventRow{
				ID: id, Type: app.EventIdentifierVerified, AccountID: account, AccountVersion: 3, Time: when,
				Data: mustJSON(app.IdentifierVerified{
					AccountID: account, IdentifierID: identifier, IdentifierType: "phone", Actor: app.AccountActor(account),
				}),
				TraceParent: "00-01020300000000000000000000000000-0405060000000000-01", TraceState: "a=b",
			},
			wantExtra: map[string]any{
				"traceparent": "00-01020300000000000000000000000000-0405060000000000-01", "tracestate": "a=b",
			},
		},
		{
			name: "registration expired, untraced",
			row: app.EventRow{
				ID: id, Type: app.EventRegistrationExpired, AccountID: account, AccountVersion: 9, Time: when,
				Data: mustJSON(app.RegistrationExpired{AccountID: account, ClientID: "web", Actor: app.SystemActor(app.FlowExpiryJob)}),
			},
			wantExtra: map[string]any{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			msg, err := amqp.Envelope(tc.row, "/auth1", 1)
			if err != nil {
				t.Fatal(err)
			}
			v.Check(t, msg.Body)
			var got map[string]any
			if err := json.Unmarshal(msg.Body, &got); err != nil {
				t.Fatal(err)
			}
			var data map[string]any
			if err := json.Unmarshal(tc.row.Data, &data); err != nil {
				t.Fatal(err)
			}
			want := map[string]any{
				"specversion": "1.0", "id": id.String(), "source": "/auth1", "type": tc.row.Type,
				"subject": account.String(), "time": "2026-10-26T09:30:00.123456Z",
				"datacontenttype": "application/json", "dataversion": float64(1),
				"accountversion": float64(tc.row.AccountVersion), "data": data,
			}
			for k, v := range tc.wantExtra {
				want[k] = v
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("body (-want +got):\n%s", diff)
			}
			wantMsg := amqp091.Publishing{
				ContentType: "application/cloudevents+json", ContentEncoding: "utf-8",
				MessageId: id.String(), DeliveryMode: amqp091.Persistent, Timestamp: when.UTC(),
				Body: msg.Body,
			}
			if diff := cmp.Diff(wantMsg, msg); diff != "" {
				t.Errorf("publishing (-want +got):\n%s", diff)
			}
		})
	}
}

// TestEnvelopeRefusesBadData checks that data which is not a JSON object is refused, not
// published: the body would not be a valid event.
func TestEnvelopeRefusesBadData(t *testing.T) {
	t.Parallel()
	for _, data := range []string{"", "null", "[]", `"x"`, "{", "1"} {
		row := app.EventRow{ID: uuid.New(), Type: app.EventDeleted, AccountID: uuid.New(), AccountVersion: 1,
			Time: time.Now(), Data: json.RawMessage(data)}
		if _, err := amqp.Envelope(row, "/auth1", 1); err == nil {
			t.Errorf("Envelope accepted data %q", data)
		}
	}
}

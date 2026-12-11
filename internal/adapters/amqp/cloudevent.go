package amqp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	amqp091 "github.com/rabbitmq/amqp091-go"

	"github.com/arafat-hasan/auth1/internal/app"
)

// The CloudEvents mapping (TDD-06 §4): structured JSON mode.
const (
	contentType     = "application/cloudevents+json"
	contentEncoding = "utf-8"
	specVersion     = "1.0"
	dataContentType = "application/json"
	// timeFormat is RFC 3339 in UTC to the microsecond, the precision timestamptz stores.
	timeFormat = "2006-01-02T15:04:05.000000Z07:00"
)

// errData is event data that is not a JSON object.
var errData = errors.New("event data is not a JSON object")

// cloudEvent is the body of a published event, its attributes in the contract's order.
type cloudEvent struct {
	SpecVersion     string          `json:"specversion"`
	ID              string          `json:"id"`
	Source          string          `json:"source"`
	Type            string          `json:"type"`
	Subject         string          `json:"subject"`
	Time            string          `json:"time"`
	DataContentType string          `json:"datacontenttype"`
	DataVersion     int             `json:"dataversion"`
	AccountVersion  int64           `json:"accountversion"`
	TraceParent     string          `json:"traceparent,omitempty"`
	TraceState      string          `json:"tracestate,omitempty"`
	Data            json.RawMessage `json:"data"`
}

// Envelope maps an outbox event row to the AMQP message auth1 publishes: a CloudEvent in
// structured JSON mode whose data is the row's data as stored, with the event id as the message
// id and persistent delivery. The routing key, the type, is the caller's. Data that is not a JSON
// object is refused: the body would not be a valid event.
func Envelope(row app.EventRow, source string, dataVersion int) (amqp091.Publishing, error) {
	data := bytes.TrimSpace(row.Data)
	if len(data) == 0 || data[0] != '{' || !json.Valid(data) {
		return amqp091.Publishing{}, fmt.Errorf("event %s: %w", row.ID, errData)
	}
	body, err := json.Marshal(cloudEvent{
		SpecVersion:     specVersion,
		ID:              row.ID.String(),
		Source:          source,
		Type:            row.Type,
		Subject:         row.AccountID.String(),
		Time:            row.Time.UTC().Format(timeFormat),
		DataContentType: dataContentType,
		DataVersion:     dataVersion,
		AccountVersion:  row.AccountVersion,
		TraceParent:     row.TraceParent,
		TraceState:      row.TraceState,
		Data:            data,
	})
	if err != nil {
		return amqp091.Publishing{}, fmt.Errorf("event %s: %w", row.ID, err)
	}
	return amqp091.Publishing{
		ContentType:     contentType,
		ContentEncoding: contentEncoding,
		MessageId:       row.ID.String(),
		DeliveryMode:    amqp091.Persistent,
		Timestamp:       row.Time.UTC(),
		Body:            body,
	}, nil
}

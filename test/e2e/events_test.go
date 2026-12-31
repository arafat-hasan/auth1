//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"testing"

	amqp "github.com/rabbitmq/amqp091-go"
)

// exchange is where auth1 publishes its events (events.exchange).
const exchange = "auth1.events"

// event is a CloudEvent as the broker delivered it.
type event struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Subject string `json:"subject"`
	Version int64  `json:"accountversion"`
	Data    obj    `json:"data"`
	raw     string
	invalid error // why the body is not JSON
}

// eventLog keeps every event published since the stack came up, in the order of arrival, as one
// consumer sees them.
type eventLog struct {
	ch   *amqp.Channel
	mu   sync.Mutex
	got  []event
	gone error // why no more will come
}

func consume(url string) (*eventLog, error) {
	conn, err := amqp.Dial(url)
	if err != nil {
		return nil, err
	}
	l := &eventLog{}
	if l.ch, err = conn.Channel(); err != nil {
		return nil, err
	}
	if err = l.ch.ExchangeDeclare(exchange, "topic", true, false, false, false, nil); err != nil {
		return nil, err
	}
	q, err := l.ch.QueueDeclare("", false, true, true, false, nil)
	if err != nil {
		return nil, err
	}
	if err = l.ch.QueueBind(q.Name, "#", exchange, false, nil); err != nil {
		return nil, err
	}
	deliveries, err := l.ch.Consume(q.Name, "", true, true, false, false, nil)
	if err != nil {
		return nil, err
	}
	closed := l.ch.NotifyClose(make(chan *amqp.Error, 1))
	go func() {
		for d := range deliveries {
			e := event{raw: string(d.Body)}
			e.invalid = json.Unmarshal(d.Body, &e)
			// All that the message says, not its body alone.
			if headers := fmt.Sprint(d.RoutingKey, d.MessageId, d.CorrelationId, d.Headers); headers != "" {
				e.raw += "\n" + headers
			}
			l.mu.Lock()
			l.got = append(l.got, e)
			l.mu.Unlock()
		}
		l.mu.Lock()
		l.gone = fmt.Errorf("the consumer of events has ended: %w", <-closed)
		l.mu.Unlock()
	}()
	return l, nil
}

// publish publishes a message that auth1 did not write.
func (l *eventLog) publish(ctx context.Context, msg amqp.Publishing) error {
	return l.ch.PublishWithContext(ctx, exchange, "e2e.planted", false, false, msg)
}

func (l *eventLog) all() []event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.got)
}

// of returns the account's events in the order they arrived, each once: the relay may publish one
// twice, under the same id (SDD R-2). Each is checked against the contract. It fails t when the
// broker has gone, or sent a message that is not JSON, which could be anybody's.
func (l *eventLog) of(t *testing.T, account string) []event {
	t.Helper()
	l.mu.Lock()
	gone := l.gone
	l.mu.Unlock()
	if gone != nil {
		t.Fatal(gone)
	}
	var out []event
	for _, e := range l.all() {
		if e.invalid != nil {
			t.Fatalf("an event is not JSON: %v\n%s", e.invalid, e.raw)
		}
		if e.Subject != account || slices.ContainsFunc(out, func(o event) bool { return o.ID == e.ID }) {
			continue
		}
		body, _, _ := cutHeaders(e.raw)
		s.eventSchema.Check(t, []byte(body))
		out = append(out, e)
	}
	return out
}

func cutHeaders(raw string) (body, headers string, ok bool) {
	for i := range raw {
		if raw[i] == '\n' {
			return raw[:i], raw[i+1:], true
		}
	}
	return raw, "", false
}

// event waits for the account's events of the type to reach the broker, and returns the only one.
func (c *client) event(account, typ string) event {
	c.Helper()
	var got []event
	eventually(c.T, sendLimit, typ+" on the broker", func() bool {
		got = slices.DeleteFunc(s.events.of(c.T, account), func(e event) bool { return e.Type != typ })
		return len(got) > 0
	})
	if len(got) != 1 {
		c.Fatalf("%d %s events; want one", len(got), typ)
	}
	return got[0]
}

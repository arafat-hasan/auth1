package amqp_test

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	amqp091 "github.com/rabbitmq/amqp091-go"

	"github.com/arafat-hasan/auth1/internal/adapters/amqp"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/testing/eventtest"
	"github.com/arafat-hasan/auth1/internal/testing/rabbitmqtest"
)

// urlFile writes url to a file and returns it.
func urlFile(t *testing.T, url string) config.SecretFile {
	t.Helper()
	path := filepath.Join(t.TempDir(), "url")
	if err := os.WriteFile(path, []byte(url+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return config.NewSecretFile(path)
}

func TestNewPublisherURL(t *testing.T) {
	t.Parallel()
	const password = "s3cret-pw"
	tests := []struct {
		name    string
		url     string
		env     config.Environment
		anyErr  bool  // refused, with any error
		wantErr error // refused with this error, when set
	}{
		{"amqps in production", "amqps://auth1:" + password + "@broker:5671/", config.EnvProduction, false, nil},
		{"amqp in development", "amqp://auth1:" + password + "@broker:5672/", config.EnvDevelopment, false, nil},
		{"amqp in production", "amqp://auth1:" + password + "@broker:5672/", config.EnvProduction, true, nil},
		{"not amqp", "https://auth1:" + password + "@broker/", config.EnvDevelopment, true, nil},
		{"not a URL", "amqps://auth1:" + password + "@bro ker:%zz/", config.EnvProduction, true, nil},
		{"empty", "  ", config.EnvProduction, false, amqp.ErrNoURL},
		{"empty in development", "", config.EnvDevelopment, false, amqp.ErrNoURL},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := amqp.NewPublisher(amqp.Options{
				URLFile: urlFile(t, tc.url), Env: tc.env, Exchange: "auth1.events", Source: "/auth1",
				PublishTimeout: time.Second,
			})
			refused := tc.anyErr || tc.wantErr != nil
			switch {
			case !refused && err != nil:
				t.Fatalf("NewPublisher = %v, want nil", err)
			case refused && err == nil:
				t.Fatal("NewPublisher accepted the URL")
			case tc.wantErr != nil && !errors.Is(err, tc.wantErr):
				t.Fatalf("NewPublisher = %v, want %v", err, tc.wantErr)
			}
			if err != nil && strings.Contains(err.Error(), password) {
				t.Errorf("the error shows the password: %v", err)
			}
		})
	}
	if _, err := amqp.NewPublisher(amqp.Options{
		URLFile: config.NewSecretFile(filepath.Join(t.TempDir(), "absent")), Env: config.EnvDevelopment,
		Exchange: "x", Source: "/auth1", PublishTimeout: time.Second,
	}); err == nil {
		t.Error("NewPublisher accepted a missing file")
	}
}

// start runs a publisher on url and exchange until the test ends, with logs to the test.
func start(t *testing.T, url, exchange string, timeout time.Duration) *amqp.Publisher {
	t.Helper()
	p, err := amqp.NewPublisher(amqp.Options{
		URLFile: urlFile(t, url), Env: config.EnvDevelopment, Exchange: exchange, Source: "/auth1",
		PublishTimeout: timeout, Logger: slog.New(slog.NewTextHandler(t.Output(), nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run = %v", err)
		}
	})
	return p
}

func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func event(typ string) app.EventRow {
	account := uuid.New()
	return app.EventRow{
		ID: uuid.Must(uuid.NewV7()), Type: typ, AccountID: account, AccountVersion: 2,
		Time: time.Now().UTC().Truncate(time.Microsecond),
		Data: []byte(`{"account_id":"` + account.String() + `","actor":{"kind":"account","id":"` + account.String() + `"}}`),
	}
}

func receive(t *testing.T, got <-chan amqp091.Delivery) amqp091.Delivery {
	t.Helper()
	select {
	case d := <-got:
		return d
	case <-time.After(10 * time.Second):
		t.Fatal("nothing arrived")
		return amqp091.Delivery{}
	}
}

// TestPublishConfirmed publishes an event and checks what a consumer receives (TDD-06 §4).
func TestPublishConfirmed(t *testing.T) {
	t.Parallel()
	url, ex := rabbitmqtest.URL(t), rabbitmqtest.Exchange(t)
	p := start(t, url, ex, 5*time.Second)
	waitFor(t, "connection", 30*time.Second, p.Connected)
	if err := p.Ready(t.Context()); err != nil {
		t.Fatalf("Ready = %v", err)
	}
	got := rabbitmqtest.Consume(t, url, ex)

	row := event(app.EventPasswordChanged)
	if err := p.Publish(t.Context(), row, 1); err != nil {
		t.Fatal(err)
	}
	d := receive(t, got)
	if d.RoutingKey != row.Type || d.MessageId != row.ID.String() || d.DeliveryMode != amqp091.Persistent ||
		d.ContentType != "application/cloudevents+json" || d.ContentEncoding != "utf-8" {
		t.Errorf("delivery: routing key %q, message id %q, mode %d, content type %q, encoding %q",
			d.RoutingKey, d.MessageId, d.DeliveryMode, d.ContentType, d.ContentEncoding)
	}
	eventtest.New(t).Check(t, d.Body)
}

// TestExchangeDeclaredTopicDurable checks that the publisher declares its exchange as the
// contract's binding says: topic, durable, not auto-delete.
func TestExchangeDeclaredTopicDurable(t *testing.T) {
	t.Parallel()
	url, ex := rabbitmqtest.URL(t), rabbitmqtest.Exchange(t)
	p := start(t, url, ex, 5*time.Second)
	waitFor(t, "connection", 30*time.Second, p.Connected)

	conn, err := amqp091.Dial(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	declare := func(kind string, durable, autoDelete bool) error {
		ch, err := conn.Channel()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ch.Close() }()
		return ch.ExchangeDeclare(ex, kind, durable, autoDelete, false, false, nil)
	}
	if err := declare("topic", true, false); err != nil {
		t.Errorf("the exchange is not topic, durable, not auto-delete: %v", err)
	}
	if err := declare("topic", false, false); err == nil {
		t.Error("the exchange is not durable")
	}
	if err := declare("fanout", true, false); err == nil {
		t.Error("the exchange is not topic")
	}
}

// TestExchangeConflict checks that an existing exchange of another kind fails the connection,
// naming the exchange.
func TestExchangeConflict(t *testing.T) {
	t.Parallel()
	url, ex := rabbitmqtest.URL(t), rabbitmqtest.Exchange(t)
	conn, err := amqp091.Dial(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ch, err := conn.Channel()
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.ExchangeDeclare(ex, "fanout", true, false, false, false, nil); err != nil {
		t.Fatal(err)
	}

	p := start(t, url, ex, time.Second)
	var readyErr error
	waitFor(t, "a failed connection", 30*time.Second, func() bool {
		readyErr = p.Ready(t.Context())
		return readyErr != nil && strings.Contains(readyErr.Error(), ex)
	})
	if p.Connected() {
		t.Error("connected despite the conflict")
	}
	if err := p.Publish(t.Context(), event(app.EventDeleted), 1); !errors.Is(err, app.ErrBrokerUnavailable) {
		t.Errorf("Publish = %v, want ErrBrokerUnavailable", err)
	}
}

// TestPublishBrokerDown checks a broker outage: Publish fails as unavailable within its timeout
// and Connected turns false; when the broker is back the publisher reconnects by itself.
func TestPublishBrokerDown(t *testing.T) {
	t.Parallel()
	s := rabbitmqtest.NewServer(t)
	ex := rabbitmqtest.Exchange(t)
	const timeout = 2 * time.Second
	p := start(t, s.URL(), ex, timeout)
	waitFor(t, "connection", 30*time.Second, p.Connected)

	s.Stop(t)
	began := time.Now()
	if err := p.Publish(t.Context(), event(app.EventDeleted), 1); !errors.Is(err, app.ErrBrokerUnavailable) {
		t.Errorf("Publish with the broker down = %v, want ErrBrokerUnavailable", err)
	}
	if took := time.Since(began); took > timeout+time.Second {
		t.Errorf("Publish took %v", took)
	}
	waitFor(t, "disconnection", 10*time.Second, func() bool { return !p.Connected() })
	if err := p.Ready(t.Context()); err == nil {
		t.Error("Ready with the broker down = nil")
	}

	s.Start(t)
	waitFor(t, "reconnection", 90*time.Second, p.Connected)
	got := rabbitmqtest.Consume(t, s.URL(), ex)
	row := event(app.EventDeleted)
	if err := p.Publish(t.Context(), row, 1); err != nil {
		t.Fatalf("Publish after reconnecting = %v", err)
	}
	if d := receive(t, got); d.MessageId != row.ID.String() {
		t.Errorf("received %q, want %q", d.MessageId, row.ID)
	}
}

// bigEvent is an event whose body is larger than the socket buffers between the publisher and the
// broker, so a broker that stops reading blocks its send.
func bigEvent(typ string) app.EventRow {
	row := event(typ)
	row.Data = []byte(`{"account_id":"` + row.AccountID.String() + `","pad":"` + strings.Repeat("x", 24<<20) + `"}`)
	return row
}

// TestPublishStalledSend checks that PublishTimeout bounds the send as well as the confirm: when
// the broker stops reading, the send blocks, and Publish still returns ErrBrokerUnavailable in
// time. The publisher then reconnects by itself.
func TestPublishStalledSend(t *testing.T) {
	t.Parallel()
	s := rabbitmqtest.NewServer(t)
	ex := rabbitmqtest.Exchange(t)
	const timeout = 2 * time.Second
	p := start(t, s.URL(), ex, timeout)
	waitFor(t, "connection", 30*time.Second, p.Connected)

	s.Pause()
	began := time.Now()
	if err := p.Publish(t.Context(), bigEvent(app.EventDeleted), 1); !errors.Is(err, app.ErrBrokerUnavailable) {
		t.Errorf("Publish with the send stalled = %v, want ErrBrokerUnavailable", err)
	}
	// Building and checking the 24 MiB envelope comes before the timeout and takes seconds under
	// -race; without the bound the send never returns at all.
	if took := time.Since(began); took > timeout+10*time.Second {
		t.Errorf("Publish with the send stalled took %v, want about %v plus the envelope", took, timeout)
	}
	s.Resume()
	waitFor(t, "a publish after reconnecting", 60*time.Second, func() bool {
		return p.Publish(t.Context(), event(app.EventDeleted), 1) == nil
	})
}

// TestPublishBlockedBroker checks a broker that blocks publishers under a resource alarm: the
// publish in progress fails as unavailable within its timeout, then the publisher reports no
// connection, so the relay claims nothing, and Ready says why. When the alarm clears it is
// connected again.
func TestPublishBlockedBroker(t *testing.T) {
	t.Parallel()
	s := rabbitmqtest.NewServer(t)
	ex := rabbitmqtest.Exchange(t)
	const timeout = 2 * time.Second
	p := start(t, s.URL(), ex, timeout)
	waitFor(t, "connection", 30*time.Second, p.Connected)
	if err := p.Publish(t.Context(), event(app.EventDeleted), 1); err != nil {
		t.Fatalf("Publish = %v", err)
	}

	s.Alarm(t, true)
	began := time.Now()
	if err := p.Publish(t.Context(), event(app.EventDeleted), 1); !errors.Is(err, app.ErrBrokerUnavailable) {
		t.Errorf("Publish under an alarm = %v, want ErrBrokerUnavailable", err)
	}
	if took := time.Since(began); took > timeout+3*time.Second {
		t.Errorf("Publish under an alarm took %v", took)
	}
	waitFor(t, "the blocked notice", 30*time.Second, func() bool { return !p.Connected() })
	if err := p.Ready(t.Context()); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Errorf("Ready while blocked = %v, want an error saying blocked", err)
	}
	if err := p.Publish(t.Context(), event(app.EventDeleted), 1); !errors.Is(err, app.ErrBrokerUnavailable) {
		t.Errorf("Publish while blocked = %v, want ErrBrokerUnavailable at once", err)
	}

	s.Alarm(t, false)
	waitFor(t, "the unblocked notice", 60*time.Second, p.Connected)
	waitFor(t, "a publish after the alarm", 60*time.Second, func() bool {
		return p.Publish(t.Context(), event(app.EventDeleted), 1) == nil
	})
}

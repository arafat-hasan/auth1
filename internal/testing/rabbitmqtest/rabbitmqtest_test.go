package rabbitmqtest

import (
	"context"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

func dial(url string) error {
	c, err := amqp.DialConfig(url, amqp.Config{Dial: amqp.DefaultDial(2 * time.Second)})
	if err != nil {
		return err
	}
	return c.Close()
}

func TestURLConnects(t *testing.T) {
	t.Parallel()
	if err := dial(URL(t)); err != nil {
		t.Fatalf("dial: %v", err)
	}
}

func TestExchangeUnique(t *testing.T) {
	t.Parallel()
	a, b := Exchange(t), Exchange(t)
	if a == b || a == "" {
		t.Fatalf("Exchange gave %q and %q, want two distinct non-empty names", a, b)
	}
}

func TestConsumeReceives(t *testing.T) {
	t.Parallel()
	url, ex := URL(t), Exchange(t)
	got := Consume(t, url, ex)

	conn, err := amqp.Dial(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	ch, err := conn.Channel()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ch.PublishWithContext(ctx, ex, "account.registered", false, false, amqp.Publishing{Body: []byte("x")}); err != nil {
		t.Fatal(err)
	}
	select {
	case d := <-got:
		if d.RoutingKey != "account.registered" || string(d.Body) != "x" {
			t.Fatalf("got %q %q", d.RoutingKey, d.Body)
		}
	case <-ctx.Done():
		t.Fatal("nothing arrived")
	}
}

func TestServerStopStart(t *testing.T) {
	t.Parallel()
	s := NewServer(t)
	if err := dial(s.URL()); err != nil {
		t.Fatalf("dial before stop: %v", err)
	}
	s.Stop(t)
	if err := dial(s.URL()); err == nil {
		t.Fatal("dial after stop succeeded")
	}
	s.Start(t)
	if err := dial(s.URL()); err != nil {
		t.Fatalf("dial after start: %v", err)
	}
}

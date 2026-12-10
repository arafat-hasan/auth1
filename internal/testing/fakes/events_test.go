package fakes_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
)

func TestEventPublisher(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := fakes.NewEventPublisher()
	if !p.Connected() {
		t.Fatal("a new publisher is not connected")
	}
	if err := p.Publish(ctx, app.EventRow{Type: "a"}, 1); err != nil {
		t.Fatal(err)
	}
	p.FailNext(app.ErrPublishRejected)
	if err := p.Publish(ctx, app.EventRow{Type: "b"}, 1); !errors.Is(err, app.ErrPublishRejected) {
		t.Fatalf("Publish after FailNext = %v", err)
	}
	p.Disconnect()
	if p.Connected() {
		t.Fatal("connected after Disconnect")
	}
	if err := p.Publish(ctx, app.EventRow{Type: "c"}, 1); !errors.Is(err, app.ErrBrokerUnavailable) {
		t.Fatalf("Publish while disconnected = %v", err)
	}
	p.Connect()

	release := p.Block()
	done := make(chan error, 1)
	go func() { done <- p.Publish(ctx, app.EventRow{Type: "d"}, 2) }()
	<-p.Entered()
	select {
	case err := <-done:
		t.Fatalf("a blocked Publish returned %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	release()
	release()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	rows, versions := p.Published()
	if len(rows) != 2 || rows[0].Type != "a" || rows[1].Type != "d" || versions[1] != 2 {
		t.Fatalf("Published() = %v %v", rows, versions)
	}
}

// TestEventPublisherBlockedTimeout checks that a blocked Publish whose context ends fails as the
// real publisher's does when no confirm comes in time: unavailable, not rejected.
func TestEventPublisherBlockedTimeout(t *testing.T) {
	t.Parallel()
	p := fakes.NewEventPublisher()
	defer p.Block()()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := p.Publish(ctx, app.EventRow{Type: "a"}, 1); !errors.Is(err, app.ErrBrokerUnavailable) {
		t.Fatalf("Publish blocked past its context = %v, want ErrBrokerUnavailable", err)
	}
}

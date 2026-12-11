package amqp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	amqp091 "github.com/rabbitmq/amqp091-go"

	"github.com/arafat-hasan/auth1/internal/app"
)

// TestSendError checks the classification of a failed send: the broker's failures are outages
// (retried, never parked); any other error is the event's own and matches neither relay failure,
// so it parks rather than being retried for ever.
func TestSendError(t *testing.T) {
	t.Parallel()
	outages := []error{
		amqp091.ErrClosed,
		fmt.Errorf("write: %w", amqp091.ErrClosed),
		&net.OpError{Op: "write", Err: errors.New("broken pipe")},
		context.DeadlineExceeded,
		context.Canceled,
		io.EOF,
		io.ErrUnexpectedEOF,
	}
	for _, err := range outages {
		if got := sendError(err); !errors.Is(got, app.ErrBrokerUnavailable) {
			t.Errorf("sendError(%v) = %v, want ErrBrokerUnavailable", err, got)
		}
	}
	own := amqp091.ErrFieldType
	got := sendError(own)
	if errors.Is(got, app.ErrBrokerUnavailable) || errors.Is(got, app.ErrPublishRejected) || !errors.Is(got, own) {
		t.Errorf("sendError(%v) = %v, want the event's own error", own, got)
	}
}

// TestRedact checks that an error quoting the URL, its user information or its password is
// replaced, and any other error is kept.
func TestRedact(t *testing.T) {
	t.Parallel()
	const u = "amqps://auth1:s3cret-pw@broker:5671/vhost" //nolint:gosec // a test value, not a credential
	for _, text := range []string{
		"dial " + u + ": refused",
		"bad credentials auth1:s3cret-pw",
		"password s3cret-pw rejected",
	} {
		if got := redact(errors.New(text), u).Error(); strings.Contains(got, "s3cret-pw") {
			t.Errorf("redact(%q) = %q, still holds the password", text, got)
		}
	}
	keep := errors.New("dial tcp 10.0.0.1:5671: connection refused")
	if got := redact(keep, u); !errors.Is(got, keep) {
		t.Errorf("redact(%v) = %v, want it kept", keep, got)
	}
}

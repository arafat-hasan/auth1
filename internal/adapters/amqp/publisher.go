package amqp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"sync"
	"time"

	amqp091 "github.com/rabbitmq/amqp091-go"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
)

// ErrNoURL is returned by NewPublisher when amqp.url_file is empty. In development serve turns
// the event relay off for it; elsewhere it is refused (TDD-08 §3.1).
var ErrNoURL = errors.New("amqp: url_file is empty")

// Reconnection backoff: from minBackoff, doubling to maxBackoff.
const (
	minBackoff = time.Second
	maxBackoff = 30 * time.Second
	// dialTimeout bounds the TCP and TLS handshake of one connection attempt.
	dialTimeout = 10 * time.Second
	// heartbeat is the AMQP heartbeat, so a dead peer is noticed within two of them.
	heartbeat = 10 * time.Second
)

// Options configure the publisher.
type Options struct {
	// URLFile holds the broker URL (amqp.url_file). The URL is read once and never appears in an
	// error or a log line.
	URLFile config.SecretFile
	// Env is app.environment: outside development the URL must be amqps.
	Env config.Environment
	// Exchange and Source are events.exchange and events.source.
	Exchange, Source string
	// PublishTimeout bounds waiting for the broker's confirm (outbox.publish_timeout).
	PublishTimeout time.Duration
	Logger         *slog.Logger
}

// Publisher implements app.EventPublisher over one AMQP connection and one confirm-mode channel,
// reconnecting by itself (TDD-06 §3.1, §4). Run owns the connection; Publish uses the current
// channel and is safe for concurrent use.
type Publisher struct {
	o   Options
	url string

	mu      sync.Mutex
	ch      *amqp091.Channel
	lost    chan struct{} // closed when ch is lost
	lastErr error         // why the last connection attempt failed or ended; nil while connected
}

var _ app.EventPublisher = (*Publisher)(nil)

// NewPublisher reads the broker URL from o.URLFile and checks it: an empty file is ErrNoURL; a
// URL that is not amqp or amqps, or not amqps outside development, is refused. It does not
// connect: Run does.
func NewPublisher(o Options) (*Publisher, error) {
	path := o.URLFile.Path()
	raw, err := os.ReadFile(path) //nolint:gosec // the path comes from the operator's configuration
	if err != nil {
		return nil, fmt.Errorf("read amqp.url_file: %w", err)
	}
	u := string(bytes.TrimSpace(raw))
	if u == "" {
		return nil, fmt.Errorf("amqp.url_file %s: %w", path, ErrNoURL)
	}
	// Neither parser's error is wrapped: both quote the URL, password included.
	parsed, err := url.Parse(u)
	if err != nil {
		return nil, fmt.Errorf("amqp.url_file %s: not a URL", path)
	}
	if _, err := amqp091.ParseURI(u); err != nil || (parsed.Scheme != "amqp" && parsed.Scheme != "amqps") {
		return nil, fmt.Errorf("amqp.url_file %s: not an amqp or amqps URL", path)
	}
	if o.Env != config.EnvDevelopment && parsed.Scheme != "amqps" {
		return nil, fmt.Errorf("amqp.url_file %s: the URL must be amqps outside development", path)
	}
	if o.Exchange == "" || o.Source == "" || o.PublishTimeout <= 0 {
		return nil, errors.New("amqp: exchange, source and publish timeout are required")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	return &Publisher{o: o, url: u, lastErr: errors.New("not connected yet")}, nil
}

// Run connects, declares the exchange and keeps the connection until ctx ends, reconnecting
// after a loss with a backoff from 1 s doubling to 30 s. It returns nil when ctx ends.
func (p *Publisher) Run(ctx context.Context) error {
	backoff := minBackoff
	failing := false
	for ctx.Err() == nil {
		conn, ch, err := p.connect()
		if err != nil {
			p.setLost(err)
			if !failing {
				p.o.Logger.Error("connect to the broker", slog.String("exchange", p.o.Exchange), slog.Any("error", err))
				failing = true
			}
			select {
			case <-ctx.Done():
			case <-time.After(backoff):
			}
			backoff = min(2*backoff, maxBackoff)
			continue
		}
		backoff = minBackoff
		failing = false
		p.o.Logger.Info("connected to the broker", slog.String("exchange", p.o.Exchange))

		connClosed := conn.NotifyClose(make(chan *amqp091.Error, 1))
		chClosed := ch.NotifyClose(make(chan *amqp091.Error, 1))
		var cause error
		select {
		case <-ctx.Done():
			cause = errors.New("stopped")
		case e := <-connClosed:
			cause = closeError("connection", e)
		case e := <-chClosed:
			cause = closeError("channel", e)
		}
		p.setLost(cause)
		_ = conn.Close()
		if ctx.Err() == nil {
			p.o.Logger.Warn("lost the broker", slog.Any("error", cause))
		}
	}
	return nil
}

// closeError describes a closed connection or channel; e is nil for a normal close.
func closeError(what string, e *amqp091.Error) error {
	if e == nil {
		return fmt.Errorf("%s closed", what)
	}
	return fmt.Errorf("%s closed: %d %s", what, e.Code, e.Reason)
}

// connect dials, opens a channel in confirm mode and declares the exchange. On success the
// channel is the one Publish uses.
func (p *Publisher) connect() (*amqp091.Connection, *amqp091.Channel, error) {
	conn, err := amqp091.DialConfig(p.url, amqp091.Config{
		Dial:       amqp091.DefaultDial(dialTimeout),
		Heartbeat:  heartbeat,
		Properties: amqp091.Table{"connection_name": "auth1"},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("dial: %w", redact(err, p.url))
	}
	ch, err := conn.Channel()
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("open a channel: %w", err)
	}
	if err := ch.Confirm(false); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("confirm mode: %w", err)
	}
	if err := ch.ExchangeDeclare(p.o.Exchange, "topic", true, false, false, false, nil); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("declare exchange %q (topic, durable): %w", p.o.Exchange, err)
	}
	p.mu.Lock()
	p.ch, p.lost, p.lastErr = ch, make(chan struct{}), nil
	p.mu.Unlock()
	return conn, ch, nil
}

// redact keeps err's text from quoting the URL, should a dial error ever do so.
func redact(err error, u string) error {
	if bytes.Contains([]byte(err.Error()), []byte(u)) {
		return errors.New("dial failed")
	}
	return err
}

// setLost drops the current channel, if any, with cause as the reason.
func (p *Publisher) setLost(cause error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ch != nil {
		close(p.lost)
		p.ch, p.lost = nil, nil
	}
	p.lastErr = cause
}

// Connected implements app.EventPublisher.
func (p *Publisher) Connected() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ch != nil
}

// Ready is the broker readiness check (SDD D-19): nil while connected, else why not. It names the
// exchange, never the URL.
func (p *Publisher) Ready(context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ch != nil {
		return nil
	}
	return fmt.Errorf("broker: exchange %q: %w", p.o.Exchange, p.lastErr)
}

// Publish implements app.EventPublisher: it publishes the row's CloudEvent to the exchange with
// the type as routing key and waits for the broker's confirm, the channel's loss or
// PublishTimeout, whichever comes first.
func (p *Publisher) Publish(ctx context.Context, row app.EventRow, dataVersion int) error {
	msg, err := Envelope(row, p.o.Source, dataVersion)
	if err != nil {
		return err
	}
	p.mu.Lock()
	ch, lost := p.ch, p.lost
	p.mu.Unlock()
	if ch == nil {
		return app.ErrBrokerUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, p.o.PublishTimeout)
	defer cancel()
	dc, err := ch.PublishWithDeferredConfirmWithContext(ctx, p.o.Exchange, row.Type, false, false, msg)
	if err != nil {
		return sendError(err)
	}
	select {
	case <-dc.Done():
		switch {
		case dc.Acked():
			return nil
		case ch.IsClosed():
			// A channel that closes nacks what it has not confirmed.
			return fmt.Errorf("%w: channel closed before the confirm", app.ErrBrokerUnavailable)
		default:
			return fmt.Errorf("%w: nack", app.ErrPublishRejected)
		}
	case <-lost:
		return fmt.Errorf("%w: connection lost before the confirm", app.ErrBrokerUnavailable)
	case <-ctx.Done():
		if ch.IsClosed() {
			return fmt.Errorf("%w: channel closed before the confirm", app.ErrBrokerUnavailable)
		}
		// A broker that holds the connection but confirms nothing (a resource alarm blocks
		// publishers) is an outage, not a refusal of this event (TDD-06 §3.1).
		return fmt.Errorf("%w: no confirm within %v", app.ErrBrokerUnavailable, p.o.PublishTimeout)
	}
}

// sendError classifies a failure to send the publish: a closed channel or connection, an I/O
// error or the timeout is the broker's (ErrBrokerUnavailable); anything else is the event's own
// and is returned as it is, so the relay parks it rather than retrying it for ever.
func sendError(err error) error {
	var nerr net.Error
	switch {
	case errors.Is(err, amqp091.ErrClosed), errors.As(err, &nerr),
		errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled),
		errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return fmt.Errorf("%w: %w", app.ErrBrokerUnavailable, err)
	default:
		return fmt.Errorf("publish: %w", err)
	}
}

package direct

import (
	"context"
	"errors"
	"log/slog"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// Transport sends a rendered message to one address, once: Mail for email, SMS for SMS.
type Transport interface {
	Send(ctx context.Context, requestID, to string, r Rendered) app.DeliveryOutcome
}

// Options are the adapter's dependencies.
type Options struct {
	// Resolver resolves the references in process (app.Resolver.Resolve).
	Resolver app.DeliveryResolver
	// Templates render the messages.
	Templates *Templates
	// Mail and SMS are the channels' transports; a nil interface is a channel not configured,
	// whose messages are parked.
	Mail, SMS Transport
	Logger    *slog.Logger
}

// Adapter implements app.MessageDelivery by sending the messages itself (TDD-06 §8.2). It is
// stateless and safe for concurrent use.
type Adapter struct {
	o Options
}

// New returns the adapter, or an error for a missing resolver, templates or logger.
func New(o Options) (*Adapter, error) {
	switch {
	case o.Resolver == nil:
		return nil, errors.New("direct: no resolver")
	case o.Templates == nil:
		return nil, errors.New("direct: no templates")
	case o.Logger == nil:
		return nil, errors.New("direct: no logger")
	}
	return &Adapter{o: o}, nil
}

// The reasons of the adapter's own outcomes: fixed texts (G-6).
const (
	reasonResolver    = "direct: resolver unavailable"
	reasonClosed      = "direct: a reference is closed"
	reasonChannel     = "direct: unknown channel"
	reasonNoTransport = "direct: no transport for the channel"
	reasonNoTemplate  = "direct: no template"
	reasonTemplate    = "direct: template failed"
)

// Send implements app.MessageDelivery. It resolves the recipient and every reference among the
// variables in one call, at send time: a resolver failure retries, and a reference the resolver
// omits is closed, so the message is dropped (TDD-06 §6). It then renders the message in the
// request's locale, else the default one, and sends it by the request's channel. A channel with
// no transport or no template, or a template that fails, is parked. The transport's outcome is
// the answer.
func (a *Adapter) Send(ctx context.Context, row app.DeliveryRow) app.DeliveryOutcome {
	req := row.Request
	refs := req.References()
	values, err := a.o.Resolver.Resolve(ctx, req.RequestID, refs)
	if err != nil {
		// The error is not logged or kept: a resolver's error may name a value.
		return app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: reasonResolver}
	}
	for _, ref := range refs {
		if _, ok := values[ref]; !ok {
			return app.DeliveryOutcome{Result: app.DeliveryDropped, Reason: reasonClosed}
		}
	}
	ch := message.Channel(req.Channel)
	var t Transport
	switch ch {
	case message.Email:
		t = a.o.Mail
	case message.SMS:
		t = a.o.SMS
	default:
		return app.DeliveryOutcome{Result: app.DeliveryParked, Reason: reasonChannel}
	}
	if t == nil {
		a.o.Logger.Error("delivery: no transport for the channel",
			"request_id", req.RequestID, "type", req.Type, "channel", req.Channel)
		return app.DeliveryOutcome{Result: app.DeliveryParked, Reason: reasonNoTransport}
	}
	r, err := a.o.Templates.Render(req.Type, req.Locale, ch, req.Substitute(values))
	switch {
	case errors.Is(err, ErrNoTemplate):
		a.o.Logger.Error("delivery: no template",
			"request_id", req.RequestID, "type", req.Type, "locale", req.Locale, "channel", req.Channel)
		return app.DeliveryOutcome{Result: app.DeliveryParked, Reason: reasonNoTemplate}
	case err != nil:
		// Render's error names the file, never a value.
		a.o.Logger.Error("delivery: template failed", "request_id", req.RequestID, "error", err)
		return app.DeliveryOutcome{Result: app.DeliveryParked, Reason: reasonTemplate}
	}
	return t.Send(ctx, req.RequestID, values[req.Recipient], r)
}

package notification

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/arafat-hasan/auth1/internal/app"
)

// DefaultTimeout bounds one send, beside the send's context, so a service that hangs is a retry
// and never a stuck sender.
const DefaultTimeout = 10 * time.Second

// maxResponse is how much of the service's answer is read, and discarded, so the connection can
// be reused.
const maxResponse = 64 << 10

// resolver names the namespace whose hook resolves the request's references (TDD-06 §5). It is
// not stored in the outbox row: the adapter adds it.
const resolver = "auth1"

// Options configure the adapter (delivery.notification).
type Options struct {
	// URL is delivery.notification.request_url: an absolute http or https URL. Plain http is
	// allowed, as to a local mesh sidecar that adds mTLS; the mesh authenticates auth1.
	URL string
	// UserAgent, when set, is sent as User-Agent, for example "auth1/1.0.0".
	UserAgent string
	// Timeout bounds one send beside its context; zero is DefaultTimeout.
	Timeout time.Duration
	// Client sends the requests; nil is a client of its own. Redirects are never followed.
	Client *http.Client
}

// Adapter POSTs delivery requests to the notification service (TDD-06 §8.1). It is stateless and
// safe for concurrent use: it sends once, and the relay owns retries (§9).
type Adapter struct {
	o      Options
	client *http.Client
}

// New returns the adapter, or an error for a URL that is not an absolute http or https URL with a
// host and without user information. The error never holds the URL.
func New(o Options) (*Adapter, error) {
	u, err := url.Parse(o.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("notification: the URL is not an absolute http or https URL")
	}
	if u.User != nil {
		return nil, errors.New("notification: the URL holds user information")
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	c := http.Client{}
	if o.Client != nil {
		c = *o.Client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Adapter{o: o, client: &c}, nil
}

// body is what is POSTed: the contract's DeliveryRequest (api/openapi.yaml).
type body struct {
	RequestID   string         `json:"request_id"`
	Type        string         `json:"type"`
	Channel     string         `json:"channel"`
	Locale      string         `json:"locale"`
	Recipient   string         `json:"recipient"`
	Variables   map[string]any `json:"variables"`
	Deadline    *time.Time     `json:"deadline,omitempty"`
	Traceparent string         `json:"traceparent,omitempty"`
	Resolver    string         `json:"resolver"`
}

// Send POSTs row's request, references only, once, with its request id as Idempotency-Key, so the
// service drops a send repeated after a lost lease (TDD-06 §3.2, §8.1). A 2xx is sent; 408, 429, a
// 5xx, a failed request or a send that ctx or the timeout ends is a retry; any other status, a
// redirect included, is parked, and so is a request id that cannot be a header value. The reason
// holds the status at most: never the reply, a header or the URL (G-6).
func (a *Adapter) Send(ctx context.Context, row app.DeliveryRow) app.DeliveryOutcome {
	r := row.Request
	if !headerValue(r.RequestID) {
		return parked("notification: the request id is not a header value")
	}
	b := body{
		RequestID: r.RequestID, Type: r.Type, Channel: r.Channel, Locale: r.Locale, Recipient: r.Recipient,
		Variables: r.Variables, Traceparent: r.Traceparent, Resolver: resolver,
	}
	if b.Variables == nil {
		b.Variables = map[string]any{}
	}
	if r.Deadline != nil {
		d := r.Deadline.UTC()
		b.Deadline = &d
	}
	payload, err := json.Marshal(b)
	if err != nil {
		return parked("notification: the request could not be built")
	}
	ctx, cancel := context.WithTimeout(ctx, a.o.Timeout)
	defer cancel()
	if ctx.Err() != nil {
		return timedOut()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.o.URL, bytes.NewReader(payload))
	if err != nil {
		return parked("notification: the request could not be built")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", r.RequestID)
	if a.o.UserAgent != "" {
		req.Header.Set("User-Agent", a.o.UserAgent)
	}
	if r.Traceparent != "" && headerValue(r.Traceparent) {
		req.Header.Set("Traceparent", r.Traceparent)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		// The error names the URL: it is not kept.
		return failed(ctx)
	}
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponse))
	_ = resp.Body.Close()
	if err != nil {
		// The answer was cut off: the service may not have kept the request, so it is sent again
		// under the same Idempotency-Key.
		return failed(ctx)
	}
	code := resp.StatusCode
	switch {
	case code >= 200 && code < 300:
		return app.DeliveryOutcome{Result: app.DeliverySent}
	case code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500:
		return app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: fmt.Sprintf("notification: service answered %d", code)}
	}
	return parked(fmt.Sprintf("notification: service answered %d", code))
}

// headerValue reports whether s is a non-empty run of visible ASCII, as a request id or a
// traceparent is.
func headerValue(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func parked(reason string) app.DeliveryOutcome {
	return app.DeliveryOutcome{Result: app.DeliveryParked, Reason: reason}
}

func timedOut() app.DeliveryOutcome {
	return app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: "notification: timed out"}
}

// failed is the retry for a request that did not complete: timed out when ctx (the send's, bounded
// by the timeout) has ended, else failed (network or TLS).
func failed(ctx context.Context) app.DeliveryOutcome {
	if ctx.Err() != nil {
		return timedOut()
	}
	return app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: "notification: request failed"}
}

// endpoint is u's scheme and host alone: a service may take a key in its path or query.
func endpoint(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Host == "" {
		return ""
	}
	return p.Scheme + "://" + p.Host
}

// String describes the options with the URL's scheme and host alone.
func (o Options) String() string {
	return fmt.Sprintf("Options{URL: %s, UserAgent: %s, Timeout: %v}", endpoint(o.URL), o.UserAgent, o.Timeout)
}

// GoString is String.
func (o Options) GoString() string { return o.String() }

// Format writes String for every verb.
func (o Options) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, o.String()) }

// LogValue implements slog.LogValuer with String.
func (o Options) LogValue() slog.Value { return slog.StringValue(o.String()) }

// String describes the adapter as its options' String does.
func (a *Adapter) String() string { return "notification.Adapter{" + a.o.String() + "}" }

// GoString is String.
func (a *Adapter) GoString() string { return a.String() }

// Format writes String for every verb.
func (a *Adapter) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, a.String()) }

// LogValue implements slog.LogValuer with String.
func (a *Adapter) LogValue() slog.Value { return slog.StringValue(a.String()) }

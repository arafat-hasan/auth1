package direct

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

	"github.com/arafat-hasan/auth1/internal/app"
)

// maxSMSResponse is how much of a gateway's response is read, and discarded, so the connection
// can be reused.
const maxSMSResponse = 64 << 10

// SMSOptions configure the SMS transport (delivery.direct.sms).
type SMSOptions struct {
	// URL is the gateway's endpoint, which takes a POST of {to, text, sender}.
	URL string
	// Sender is the sender name or number; empty leaves it out of the body.
	Sender string
	// Token, when set, is sent as a bearer token.
	Token string
	// Client sends the requests; nil is a client of its own. Redirects are never followed.
	Client *http.Client
}

// SMS sends rendered messages to a generic HTTP SMS gateway (TDD-06 §8.2). It is safe for
// concurrent use.
type SMS struct {
	o      SMSOptions
	client *http.Client
}

// NewSMS returns the transport, or an error for a URL that is not an absolute http or https URL
// without user information. Whether http is allowed is the configuration's rule, not the
// transport's.
func NewSMS(o SMSOptions) (*SMS, error) {
	u, err := url.Parse(o.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("sms: the URL is not an absolute http or https URL")
	}
	if u.User != nil {
		return nil, errors.New("sms: the URL holds user information")
	}
	c := http.Client{}
	if o.Client != nil {
		c = *o.Client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &SMS{o: o, client: &c}, nil
}

// smsBody is the gateway's request body.
type smsBody struct {
	To     string `json:"to"`
	Text   string `json:"text"`
	Sender string `json:"sender,omitempty"`
}

// Send posts r's text to the number to, once, under ctx, with requestID as Idempotency-Key so a
// gateway can drop a send repeated after a lost lease. A 2xx is sent; 408, 429, 5xx or a failed
// request is a retry; any other status, a redirect included, is parked. The reason holds the
// status alone, never the response, the number or the URL (G-6).
func (s *SMS) Send(ctx context.Context, requestID, to string, r Rendered) app.DeliveryOutcome {
	body, err := json.Marshal(smsBody{To: to, Text: r.Text, Sender: s.o.Sender})
	if err != nil {
		return parked("sms: the message could not be built")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.o.URL, bytes.NewReader(body))
	if err != nil {
		return parked("sms: the request could not be built")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", requestID)
	if s.o.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.o.Token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		// The error names the URL: it is not kept.
		if ctx.Err() != nil {
			return app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: "sms: timed out"}
		}
		return app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: "sms: request failed"}
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSMSResponse))
	_ = resp.Body.Close()
	code := resp.StatusCode
	switch {
	case code >= 200 && code < 300:
		return app.DeliveryOutcome{Result: app.DeliverySent}
	case code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500:
		return app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: fmt.Sprintf("sms: gateway answered %d", code)}
	}
	return parked(fmt.Sprintf("sms: gateway answered %d", code))
}

// String describes the options with the URL's scheme and host alone, since a gateway may take a
// key in its path or query, and without the token.
func (o SMSOptions) String() string {
	endpoint := ""
	if u, err := url.Parse(o.URL); err == nil && u.Host != "" {
		endpoint = u.Scheme + "://" + u.Host
	}
	token := ""
	if o.Token != "" {
		token = "[redacted]"
	}
	return fmt.Sprintf("SMSOptions{URL: %s, Sender: %s, Token: %s}", endpoint, o.Sender, token)
}

// GoString is String.
func (o SMSOptions) GoString() string { return o.String() }

// Format writes String for every verb.
func (o SMSOptions) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, o.String()) }

// LogValue implements slog.LogValuer with String.
func (o SMSOptions) LogValue() slog.Value { return slog.StringValue(o.String()) }

// String describes the transport as its options' String does.
func (s SMS) String() string { return "SMS{" + s.o.String() + "}" }

// GoString is String.
func (s SMS) GoString() string { return s.String() }

// Format writes String for every verb.
func (s SMS) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

// LogValue implements slog.LogValuer with String.
func (s SMS) LogValue() slog.Value { return slog.StringValue(s.String()) }

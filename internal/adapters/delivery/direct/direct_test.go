package direct_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/arafat-hasan/auth1/internal/adapters/delivery/direct"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

const (
	refTarget = "auth1:challenge-target:0192a7f0-0000-7000-8000-000000000001"
	refSecret = "auth1:secret:0192a7f0-0000-7000-8000-000000000001" //nolint:gosec // a reference, not a secret
	refEmail  = "auth1:identifier:0192a7f0-0000-7000-8000-000000000002"
	refLink   = "auth1:link:0192a7f0-0000-7000-8000-000000000001"
	marker    = "VALUE-MARKER"
)

// fakeResolver answers with values, less the omitted references, or with err.
type fakeResolver struct {
	values  map[string]string
	omit    string
	err     error
	gotRefs []string
}

func (f *fakeResolver) Resolve(_ context.Context, _ string, refs []string) (map[string]string, error) {
	f.gotRefs = refs
	if f.err != nil {
		return nil, f.err
	}
	out := map[string]string{}
	for _, r := range refs {
		if v, ok := f.values[r]; ok && r != f.omit {
			out[r] = v
		}
	}
	return out, nil
}

type sent struct {
	requestID, to string
	r             direct.Rendered
}

// fakeTransport records its sends and answers out.
type fakeTransport struct {
	mu   sync.Mutex
	sent []sent
	out  app.DeliveryOutcome
}

func (f *fakeTransport) Send(_ context.Context, requestID, to string, r direct.Rendered) app.DeliveryOutcome {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, sent{requestID, to, r})
	if f.out.Result == 0 {
		return app.DeliveryOutcome{Result: app.DeliverySent}
	}
	return f.out
}

func adapterTemplates(t *testing.T) *direct.Templates {
	t.Helper()
	f := func(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }
	tm, err := direct.LoadTemplates(fstest.MapFS{
		"auth.sign_in_code/en/sms.txt":                f("Code {{.code}}"),
		"auth.email_verification_link/en/subject.txt": f("Verify"),
		"auth.email_verification_link/en/body.txt":    f("Open {{.link}}"),
		"auth.email_verification_link/en/body.html":   f(`<a href="{{.link}}">open</a>`),
		"auth.email_verification_link/fr/subject.txt": f("Vérifiez"),
		"auth.email_verification_link/fr/body.txt":    f("Ouvrez {{.link}}"),
		"auth.email_verification_link/fr/body.html":   f(`<a href="{{.link}}">ouvrir</a>`),
		"auth.broken/en/sms.txt":                      f("{{.absent}}"),
	}, "en")
	if err != nil {
		t.Fatal(err)
	}
	return tm
}

func smsRow(typ string) app.DeliveryRow {
	return app.DeliveryRow{Request: app.DeliveryRequest{
		RequestID: "0192a7f0-0000-7000-8000-000000000001:1", Type: typ, Channel: string(message.SMS), Locale: "en",
		Recipient: refTarget, Variables: map[string]any{"code": refSecret, "ttl_minutes": 10},
	}}
}

func emailRow(locale string) app.DeliveryRow {
	return app.DeliveryRow{Request: app.DeliveryRequest{
		RequestID: "0192a7f0-0000-7000-8000-000000000001:2", Type: "auth.email_verification_link",
		Channel: string(message.Email), Locale: locale, Recipient: refEmail, Variables: map[string]any{"link": refLink},
	}}
}

type harness struct {
	resolver  *fakeResolver
	mail, sms *fakeTransport
	adapter   *direct.Adapter
	log       *bytes.Buffer
}

func newHarness(t *testing.T, edit ...func(*direct.Options)) *harness {
	t.Helper()
	h := &harness{
		resolver: &fakeResolver{values: map[string]string{
			refTarget: "+447700900123", refSecret: "123456", refEmail: "ann@example.org", refLink: "https://x/verify#token=t",
		}},
		mail: &fakeTransport{}, sms: &fakeTransport{}, log: &bytes.Buffer{},
	}
	o := direct.Options{Resolver: h.resolver, Templates: adapterTemplates(t), Mail: h.mail, SMS: h.sms,
		Logger: slog.New(slog.NewTextHandler(h.log, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	for _, e := range edit {
		e(&o)
	}
	a, err := direct.New(o)
	if err != nil {
		t.Fatal(err)
	}
	h.adapter = a
	return h
}

func TestAdapterSMS(t *testing.T) {
	h := newHarness(t)
	if out := h.adapter.Send(t.Context(), smsRow("auth.sign_in_code")); out.Result != app.DeliverySent {
		t.Fatalf("outcome %+v, want sent", out)
	}
	if len(h.sms.sent) != 1 || len(h.mail.sent) != 0 {
		t.Fatalf("sends: sms %d, mail %d", len(h.sms.sent), len(h.mail.sent))
	}
	s := h.sms.sent[0]
	if s.requestID != "0192a7f0-0000-7000-8000-000000000001:1" || s.to != "+447700900123" || s.r.Text != "Code 123456" {
		t.Errorf("sent %q to %q: %q", s.requestID, s.to, s.r.Text)
	}
	if strings.Join(h.resolver.gotRefs, " ") != refTarget+" "+refSecret {
		t.Errorf("resolved %v, want the recipient and the secret", h.resolver.gotRefs)
	}
}

func TestAdapterEmail(t *testing.T) {
	h := newHarness(t)
	if out := h.adapter.Send(t.Context(), emailRow("en")); out.Result != app.DeliverySent {
		t.Fatalf("outcome %+v, want sent", out)
	}
	if len(h.mail.sent) != 1 || len(h.sms.sent) != 0 {
		t.Fatalf("sends: mail %d, sms %d", len(h.mail.sent), len(h.sms.sent))
	}
	if s := h.mail.sent[0]; s.to != "ann@example.org" || s.r.Subject != "Verify" || s.r.Text != "Open https://x/verify#token=t" {
		t.Errorf("sent to %q: %q / %q", s.to, s.r.Subject, s.r.Text)
	}
}

func TestAdapterLocaleFallback(t *testing.T) {
	h := newHarness(t)
	for locale, subject := range map[string]string{"fr": "Vérifiez", "de": "Verify", "": "Verify"} {
		if out := h.adapter.Send(t.Context(), emailRow(locale)); out.Result != app.DeliverySent {
			t.Fatalf("locale %q: outcome %+v", locale, out)
		}
		if got := h.mail.sent[len(h.mail.sent)-1].r.Subject; got != subject {
			t.Errorf("locale %q: subject %q, want %q", locale, got, subject)
		}
	}
}

func TestAdapterOutcomes(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*direct.Options)
		h    func(*harness)
		row  app.DeliveryRow
		want app.DeliveryResult
	}{
		{name: "resolver unavailable", h: func(h *harness) { h.resolver.err = app.ErrResolverUnavailable },
			row: smsRow("auth.sign_in_code"), want: app.DeliveryRetry},
		{name: "resolver failed", h: func(h *harness) { h.resolver.err = errors.New("boom " + marker) },
			row: smsRow("auth.sign_in_code"), want: app.DeliveryRetry},
		{name: "recipient closed", h: func(h *harness) { h.resolver.omit = refTarget },
			row: smsRow("auth.sign_in_code"), want: app.DeliveryDropped},
		{name: "secret closed", h: func(h *harness) { h.resolver.omit = refSecret },
			row: smsRow("auth.sign_in_code"), want: app.DeliveryDropped},
		{name: "no template", row: smsRow("auth.notice_password_changed"), want: app.DeliveryParked},
		{name: "template fails", row: smsRow("auth.broken"), want: app.DeliveryParked},
		{name: "no SMS transport", edit: func(o *direct.Options) { o.SMS = nil },
			row: smsRow("auth.sign_in_code"), want: app.DeliveryParked},
		{name: "no mail transport", edit: func(o *direct.Options) { o.Mail = nil },
			row: emailRow("en"), want: app.DeliveryParked},
		{name: "unknown channel", row: func() app.DeliveryRow { r := smsRow("auth.sign_in_code"); r.Request.Channel = "fax"; return r }(),
			want: app.DeliveryParked},
		{name: "transport retries", h: func(h *harness) {
			h.sms.out = app.DeliveryOutcome{Result: app.DeliveryRetry, Reason: "sms: gateway answered 503"}
		}, row: smsRow("auth.sign_in_code"), want: app.DeliveryRetry},
	} {
		t.Run(c.name, func(t *testing.T) {
			var edits []func(*direct.Options)
			if c.edit != nil {
				edits = append(edits, c.edit)
			}
			h := newHarness(t, edits...)
			if c.h != nil {
				c.h(h)
			}
			out := h.adapter.Send(t.Context(), c.row)
			if out.Result != c.want || out.Reason == "" {
				t.Errorf("outcome %+v, want %v with a reason", out, c.want)
			}
			if c.want != app.DeliveryRetry || c.h == nil || h.sms.out.Result == 0 {
				if n := len(h.sms.sent) + len(h.mail.sent); n != 0 {
					t.Errorf("%d sends, want none", n)
				}
			}
		})
	}
}

// TestAdapterNoValueInReason runs every path with resolved values that carry a marker: neither
// a reason nor a log line holds one (G-6).
func TestAdapterNoValueInReason(t *testing.T) {
	rows := []app.DeliveryRow{smsRow("auth.sign_in_code"), smsRow("auth.notice_password_changed"), smsRow("auth.broken"), emailRow("fr")}
	cases := []func(*harness){
		func(*harness) {},
		func(h *harness) { h.resolver.omit = refSecret },
		func(h *harness) { h.resolver.err = errors.New(marker) },
		func(h *harness) {
			h.sms.out = app.DeliveryOutcome{Result: app.DeliveryParked, Reason: "sms: gateway answered 400"}
		},
	}
	for _, edit := range []func(*direct.Options){func(*direct.Options) {}, func(o *direct.Options) { o.SMS, o.Mail = nil, nil }} {
		for _, prep := range cases {
			for _, row := range rows {
				h := newHarness(t, edit)
				for k := range h.resolver.values {
					h.resolver.values[k] = marker + "-" + h.resolver.values[k]
				}
				prep(h)
				out := h.adapter.Send(t.Context(), row)
				if strings.Contains(out.Reason, marker) || strings.Contains(h.log.String(), marker) {
					t.Errorf("%s: reason %q, log %q: a value leaked", row.Request.Type, out.Reason, h.log.String())
				}
			}
		}
	}
}

func TestNewRefuses(t *testing.T) {
	tm := adapterTemplates(t)
	r := &fakeResolver{}
	l := slog.New(slog.DiscardHandler)
	for name, o := range map[string]direct.Options{
		"no resolver":  {Templates: tm, Logger: l},
		"no templates": {Resolver: r, Logger: l},
		"no logger":    {Resolver: r, Templates: tm},
	} {
		if _, err := direct.New(o); err == nil {
			t.Errorf("%s: New succeeded", name)
		}
	}
}

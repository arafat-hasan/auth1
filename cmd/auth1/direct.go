package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"os"
	"slices"
	"strings"

	"github.com/arafat-hasan/auth1/internal/adapters/delivery/direct"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// directParts are the direct adapter's templates and transports, loaded at start-up. A nil
// transport is a channel nothing is sent by.
type directParts struct {
	templates *direct.Templates
	mail      direct.Transport
	sms       direct.Transport
}

// loadDirect loads the direct adapter's parts when delivery.adapter is direct (TDD-06 §8.2,
// TDD-08 §3.1), for config check and serve; nil, nil for another adapter. It refuses templates
// that do not load, a secret file that cannot be read or is empty, and a channel in use (one an
// identifier type sends by) with no transport. A phone type that allows no new number may still
// have accounts with a verified phone, which a support change tells (TDD-02 §7.2): it needs no
// gateway, but uses one that is configured, and is warned of without one. It warns once per message
// type that a channel in use has no template for in the default locale: those messages will be
// parked. rootCAs verify the mail server; nil uses the system roots. No secret is printed.
func loadDirect(cfg *config.Config, registry *identifier.Registry, types *message.Types, rootCAs *x509.CertPool,
	logger *slog.Logger,
) (*directParts, []*config.Problem) {
	if cfg.Delivery.Adapter != config.DeliveryDirect {
		return nil, nil
	}
	d := cfg.Delivery.Direct
	var problems []*config.Problem
	fail := func(path, format string, args ...any) {
		problems = append(problems, &config.Problem{Path: path, Message: fmt.Sprintf(format, args...)})
	}
	parts := &directParts{}

	templates, err := direct.LoadTemplates(os.DirFS(d.TemplatesDir), cfg.Locales.Default)
	if err != nil {
		fail("delivery.direct.templates_dir", "%v", err)
	}
	parts.templates = templates

	inUse := channelsInUse(registry)
	if slices.Contains(inUse, message.Email) {
		if d.SMTP.Host == "" {
			fail("delivery.direct.smtp.host", "required: an identifier type is sent by email")
		} else if m := newMail(d.SMTP, rootCAs, fail); m != nil {
			parts.mail = m
		}
	}
	smsInUse := slices.Contains(inUse, message.SMS)
	heldPhones := !smsInUse && hasChannel(registry, message.SMS)
	switch {
	case d.SMS.URL != "" && (smsInUse || heldPhones):
		if s := newSMS(d.SMS, fail); s != nil {
			parts.sms = s
		}
	case smsInUse:
		fail("delivery.direct.sms.url", "required: an identifier type is sent by SMS")
	}
	if len(problems) > 0 {
		return nil, problems
	}
	if heldPhones {
		if parts.sms != nil {
			inUse = append(inUse, message.SMS)
		} else {
			logger.Warn("delivery: no SMS gateway; messages to phones already verified will be parked: " +
				"set delivery.direct.sms.url or, if no account has a phone, remove the phone type from identifiers")
		}
	}
	warnMissingTemplates(templates, types, inUse, cfg.Locales.Default, logger)
	return parts, nil
}

// hasChannel reports whether a configured identifier type sends by ch, whatever its policy allows.
func hasChannel(registry *identifier.Registry, ch message.Channel) bool {
	return slices.ContainsFunc(registry.Types(), func(name string) bool {
		t, ok := registry.Type(name)
		return ok && t.Channel() == ch
	})
}

// channelsInUse returns the channels the configured identifier types need. A phone type whose
// calling_codes is empty allows no new number (TDD-01 §2.3), so it needs none; phones verified
// before may still be written to (loadDirect).
func channelsInUse(registry *identifier.Registry) []message.Channel {
	var out []message.Channel
	for _, name := range registry.Types() {
		t, _ := registry.Type(name)
		p, _ := registry.Policy(name)
		if t.Channel() == message.SMS && len(p.CallingCodes) == 0 {
			continue
		}
		if !slices.Contains(out, t.Channel()) {
			out = append(out, t.Channel())
		}
	}
	return out
}

// newMail builds the SMTP transport, reporting a problem through fail and returning nil.
func newMail(c config.SMTP, rootCAs *x509.CertPool, fail func(path, format string, args ...any)) *direct.Mail {
	from, err := mail.ParseAddress(c.From)
	if err != nil {
		fail("delivery.direct.smtp.from", "not an address")
		return nil
	}
	password, err := readSecret(c.PasswordFile)
	if err != nil {
		fail("delivery.direct.smtp.password_file", "%v", err)
		return nil
	}
	m, err := direct.NewMail(direct.MailOptions{Host: c.Host, Port: c.Port, From: *from, Username: c.Username,
		Password: password, RootCAs: rootCAs})
	if err != nil {
		fail("delivery.direct.smtp", "%v", err)
		return nil
	}
	return m
}

// newSMS builds the SMS transport, reporting a problem through fail and returning nil.
func newSMS(c config.SMS, fail func(path, format string, args ...any)) *direct.SMS {
	token, err := readSecret(c.TokenFile)
	if err != nil {
		fail("delivery.direct.sms.token_file", "%v", err)
		return nil
	}
	s, err := direct.NewSMS(direct.SMSOptions{URL: c.URL, Sender: c.Sender, Token: token})
	if err != nil {
		fail("delivery.direct.sms.url", "%v", err)
		return nil
	}
	return s
}

// readSecret reads an optional secret file, less its final line break: "" when none is
// configured, an error naming the path only when it cannot be read or holds nothing.
func readSecret(f config.SecretFile) (string, error) {
	if !f.IsSet() {
		return "", nil
	}
	raw, err := os.ReadFile(f.Path())
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			return "", fmt.Errorf("%s: %w", f.Path(), pe.Err)
		}
		return "", fmt.Errorf("%s: cannot be read", f.Path())
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	if s == "" {
		return "", fmt.Errorf("%s: empty", f.Path())
	}
	return s, nil
}

// warnMissingTemplates logs, once per message type, the channels in use that the type has no
// template for in the default locale. A purpose without a fixed channel can go by any channel in
// use, and so can a notice that may go to every address; another notice only by email when email is
// in use (else by any), and another purpose only by its own.
func warnMissingTemplates(tm *direct.Templates, types *message.Types, inUse []message.Channel, locale string,
	logger *slog.Logger,
) {
	missing := map[string][]string{}
	var order []string
	for _, p := range message.Purposes() {
		spec, _ := message.SpecOf(p)
		channels := inUse
		switch {
		case p.ToAll(): // for a change by support, by every channel in use
		case p.Notice() && slices.Contains(inUse, message.Email):
			channels = []message.Channel{message.Email}
		case spec.Channel != "" && !p.Notice():
			channels = []message.Channel{spec.Channel}
		}
		typ := types.Type(p)
		for _, ch := range channels {
			if !slices.Contains(inUse, ch) || tm.Has(typ, locale, ch) || slices.Contains(missing[typ], string(ch)) {
				continue
			}
			if missing[typ] == nil {
				order = append(order, typ)
			}
			missing[typ] = append(missing[typ], string(ch))
		}
	}
	for _, typ := range order {
		logger.Warn("delivery: no template in the default locale; these messages will be parked",
			"type", typ, "locale", locale, "channels", strings.Join(missing[typ], ","))
	}
}

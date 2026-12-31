//go:build e2e

package e2e

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// vault collects what a client sent and got that must appear nowhere else (T-9): every string of
// every exchange but those that say nothing secret. So what an operation takes or answers next is
// looked for as well, until it is named here as public.
type vault struct {
	secrets  map[string]string // the value, and what it was last
	kinds    map[string]bool   // all that a value was
	requests []string          // the request ids of the exchanges
}

func newVault() *vault { return &vault{secrets: map[string]string{}, kinds: map[string]bool{}} }

// public are the fields that hold no identifier and no secret.
var public = []string{
	"account_id", "account_status", "actor", "allowed_types", "amr", "aud", "change", "client_id", "created_at", "current",
	"detail", "expires_at", "field", "flow_id", "how", "id", "identifier_id", "identifier_type", "instance", "iss", "kind",
	"last_used_at", "locale", "masked", "next_resend_at", "occurred_at", "pending_types", "proof", "purpose", "reason", "reason_code",
	"registered_via", "remaining_codes", "roles", "scope", "session_id", "sid", "status", "status_changed_at", "status_reason", "sub",
	"title", "token_type", "type", "updated_at", "verified_at", "verified_types", "via",
}

// problemCode is a code of a problem or of a next step, in the field that also holds an OTP.
var problemCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`)

// add keeps a value under what it is.
func (v *vault) add(what, value string) {
	if value != "" {
		v.secrets[value], v.kinds[what] = what, true
	}
}

// walk adds every string of a JSON value that is not public.
func (v *vault) walk(what, name string, value any) {
	switch value := value.(type) {
	case map[string]any:
		for k, x := range value {
			if !slices.Contains(public, k) {
				v.walk(what, k, x)
			}
		}
	case []any:
		for _, x := range value {
			v.walk(what, name, x)
		}
	case string:
		if name != "code" || !problemCode.MatchString(value) {
			v.add(what+" "+name, value)
		}
	}
}

func (v *vault) exchange(q call, a answer) {
	v.requests = append(v.requests, a.header.Get("X-Request-Id"))
	v.walk(a.call+" sent", "", q.body)
	for name, values := range q.form {
		for _, value := range values {
			v.add(a.call+" sent "+name, value)
		}
	}
	v.add(a.call+" sent the access token", q.token)
	for name, value := range q.cookies {
		v.add(a.call+" sent the cookie "+name, value)
	}
	v.walk(a.call+" answered", "", a.body)
	for _, name := range []string{refreshCookie, deviceCookie} {
		v.add(a.call+" set the cookie "+name, a.cookie(name))
	}
}

// message keeps the code or link of a message, and the address it went to.
func (v *vault) message(m message) {
	v.add(m.Type+" to", m.To)
	v.walk(m.Type, "", m.Variables)
}

// needle is what to look for: a text in lower case, or a pattern.
type needle struct {
	what, text string
	pattern    *regexp.Regexp
}

func (n needle) in(text string) bool {
	if n.pattern != nil {
		return n.pattern.MatchString(text)
	}
	return strings.Contains(text, n.text)
}

var (
	code   = regexp.MustCompile(`^[0-9]{6,10}$`)
	phone  = regexp.MustCompile(`^\+44[0-9 ()-]+$`)
	link   = regexp.MustCompile(`#token=(.+)$`)
	email  = regexp.MustCompile(`^([^@\s]+)@[^@\s]+$`)
	unique = regexp.MustCompile(`x[0-9a-f]{12,}x`) // in what T-9 makes up
)

// decoded returns the bytes that a value may stand for: a TOTP secret is given in base32, and a
// token or handle in base64url. auth1 holds the bytes, and could write them in another form.
func decoded(value string) [][]byte {
	var out [][]byte
	for _, decode := range []func(string) ([]byte, error){
		base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString, base64.RawURLEncoding.DecodeString,
	} {
		if b, err := decode(value); err == nil && len(b) >= 16 { // shorter, it is not one of these
			out = append(out, b)
		}
	}
	return out
}

// needles returns the forms to look for of each secret. The part of a value that nothing else has
// is enough, and finds the value however it is written or escaped around it.
func (v *vault) needles() []needle {
	var out []needle
	add := func(what, text string) { out = append(out, needle{what: what, text: strings.ToLower(text)}) }
	encoded := func(what string, b []byte) {
		add(what+", in hexadecimal", hex.EncodeToString(b))
		add(what+", in base64", base64.RawStdEncoding.EncodeToString(b))
		add(what+", in base64url", base64.RawURLEncoding.EncodeToString(b))
	}
	for value, what := range v.secrets {
		parts := []string{value}
		switch {
		case code.MatchString(value):
			// A number of its own: not part of an id, of a time or of a decimal.
			out = append(out, needle{what: what, pattern: regexp.MustCompile(`(^|[^0-9a-z.])` + value + `($|[^0-9a-z.]|\.($|[^0-9a-z]))`)})
		case phone.MatchString(value):
			// As typed, and its national digits, which every other form of it has.
			digits := strings.Map(func(r rune) rune {
				if r < '0' || r > '9' {
					return -1
				}
				return r
			}, value)
			parts = append(parts, strings.TrimPrefix(digits, "44"))
		case unique.MatchString(value):
			parts = append(parts, unique.FindString(value))
		case email.MatchString(value):
			parts = append(parts, email.FindStringSubmatch(value)[1])
		case link.MatchString(value):
			parts = append(parts, link.FindStringSubmatch(value)[1])
		case strings.Count(value, ".") == 2: // an access token: any part of it but the header, which all share
			parts = append(parts, strings.Split(value, ".")[1:]...)
		case strings.Contains(what, "recovery_code"):
			parts = append(parts, strings.ReplaceAll(value, "-", ""))
		}
		for _, p := range parts {
			if !code.MatchString(p) || len(p) == 10 { // else the pattern above
				add(what, p)
			}
			if escaped := url.QueryEscape(p); escaped != p {
				add(what+", escaped", escaped)
			}
			encoded(what, []byte(p))
		}
		for _, b := range decoded(value) {
			encoded(what+", decoded", b)
		}
	}
	return out
}

// find returns which secret appears where, a line for each.
func find(needles []needle, places map[string][]string) []string {
	var hits []string
	for place, texts := range places {
		text := strings.ToLower(strings.Join(texts, "\n"))
		for _, n := range needles {
			if n.in(text) {
				hits = append(hits, fmt.Sprintf("%s: %s", place, n.what))
			}
		}
	}
	slices.Sort(hits)
	return slices.Compact(hits)
}

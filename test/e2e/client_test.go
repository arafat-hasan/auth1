//go:build e2e

package e2e

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

const (
	origin = "http://localhost:3000" // the web client's
	// The callers of stack/config.yaml: every scope, directory:read alone, and the scope of the hook
	// alone.
	support  = "spiffe://cluster.local/ns/example/sa/support"
	reader   = "spiffe://cluster.local/ns/example/sa/reader"
	notifier = "spiffe://cluster.local/ns/example/sa/notification"

	refreshCookie = "__Secure-auth1_rt"
	deviceCookie  = "__Host-auth1_dev"

	// sendLimit is how long a message or an event may take to arrive.
	sendLimit = 30 * time.Second
)

// obj is a JSON object.
type obj = map[string]any

// client drives the stack as one person, or one service, would.
type client struct {
	*testing.T
	on   *replica // the replica that answers
	used map[string]bool
	seen *vault // what it sent and got, for T-9; nil elsewhere
}

func newClient(t *testing.T) *client {
	t.Helper()
	started.Add(1)
	return &client{T: t, on: s.a, used: map[string]bool{}}
}

// at is the client on another replica.
func (c *client) at(r *replica) *client {
	other := *c
	other.on = r
	return &other
}

// call is a request. The zero values are left out.
type call struct {
	method, path string
	body         obj
	form         url.Values
	token        string            // the access token
	cookies      map[string]string // sent with the web client's Origin
	identity     string            // the calling service's workload identity
	key          string            // Idempotency-Key
	malformed    bool              // the request breaks the contract on purpose
}

// answer is a response.
type answer struct {
	t      *testing.T
	call   string
	status int
	header http.Header
	raw    []byte
	body   obj
}

// do sends q from a client address of its own and checks the exchange against the contract.
func (c *client) do(q call) answer {
	c.Helper()
	var body []byte
	contentType := ""
	switch {
	case q.form != nil:
		body, contentType = []byte(q.form.Encode()), "application/x-www-form-urlencoded"
	case q.body != nil:
		var err error
		if body, err = json.Marshal(q.body); err != nil {
			c.Fatal(err)
		}
		contentType = "application/json"
	}
	build := func(base string) *http.Request {
		req, err := http.NewRequestWithContext(c.Context(), q.method, base+q.path, bytes.NewReader(body))
		if err != nil {
			c.Fatal(err)
		}
		set := func(name, value string) {
			if value != "" {
				req.Header.Set(name, value)
			}
		}
		set("Content-Type", contentType)
		set("User-Agent", "auth1-e2e")
		set("X-Forwarded-For", clientAddress())
		set("Idempotency-Key", q.key)
		if q.token != "" {
			set("Authorization", "Bearer "+q.token)
		}
		if q.identity != "" {
			set("X-Forwarded-Client-Cert", "URI="+q.identity)
			if q.key != "" {
				set("Auth1-Actor", "staff:7f3c")
			}
		}
		// Set here, since a cookie jar would not send a Secure cookie over http.
		var cookies []string
		for name, value := range q.cookies {
			cookies = append(cookies, name+"="+value)
			set("Origin", origin)
		}
		set("Cookie", strings.Join(cookies, "; "))
		return req
	}
	resp, err := httpClient.Do(build(c.on.url()))
	if err != nil {
		c.Fatal(err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		c.Fatal(err)
	}
	if !q.malformed {
		resp.Body = io.NopCloser(bytes.NewReader(raw))
		s.checkContract(func(v *apitest.Validator) { v.Check(c, build(""), resp) })
	}
	a := answer{t: c.T, call: q.method + " " + q.path, status: resp.StatusCode, header: resp.Header, raw: raw}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &a.body); err != nil {
			c.Fatalf("%s: body %s: %v", a.call, raw, err)
		}
	}
	if c.seen != nil {
		c.seen.exchange(q, a)
	}
	return a
}

// checkContract runs check alone, and lets the next one in also when check ends its test.
func (st *stack) checkContract(check func(*apitest.Validator)) {
	st.contractMu.Lock()
	defer st.contractMu.Unlock()
	check(st.contract)
}

func (c *client) post(path string, body obj) answer {
	c.Helper()
	return c.do(call{method: http.MethodPost, path: path, body: body})
}

// clientAddress is an address nobody has used: the per-IP limits count IPv6 by /64, here random.
func clientAddress() string {
	a := [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}
	_, _ = rand.Read(a[4:8]) // never fails
	return netip.AddrFrom16(a).String()
}

// want fails unless the answer has status and, with a code, that problem code.
func (a answer) want(status int, code string) answer {
	a.t.Helper()
	if got, _ := a.body["code"].(string); a.status != status || got != code {
		a.t.Fatalf("%s: %d %s; want %d %s", a.call, a.status, a.raw, status, code)
	}
	return a
}

// str returns the string at name in the answer's body.
func (a answer) str(name string) string {
	a.t.Helper()
	v, ok := a.body[name].(string)
	if !ok || v == "" {
		a.t.Fatalf("%s: no %s in %s", a.call, name, a.raw)
	}
	return v
}

// strs returns the strings at name in the answer's body.
func (a answer) strs(name string) []string {
	a.t.Helper()
	list, ok := a.body[name].([]any)
	if !ok {
		a.t.Fatalf("%s: no list %s in %s", a.call, name, a.raw)
	}
	out := make([]string, len(list))
	for i, v := range list {
		out[i], _ = v.(string)
	}
	return out
}

// cookie returns the value the answer sets the cookie name to, "" when it does not set or clears it.
func (a answer) cookie(name string) string {
	for _, line := range a.header.Values("Set-Cookie") {
		if c, err := http.ParseSetCookie(line); err == nil && c.Name == name {
			return c.Value
		}
	}
	return ""
}

// retryAfter fails unless the answer has a Retry-After of at most limit.
func (a answer) retryAfter(limit time.Duration) {
	a.t.Helper()
	d, err := time.ParseDuration(a.header.Get("Retry-After") + "s")
	if err != nil || d < time.Second || d > limit {
		a.t.Errorf("%s: Retry-After %q; want 1 s to %s", a.call, a.header.Get("Retry-After"), limit)
	}
}

// message is what the notification service would have sent.
type message struct {
	RequestID string `json:"request_id"`
	Type      string `json:"type"`
	To        string `json:"to"`
	Variables obj    `json:"variables"`
}

// messages returns every message to an address, newest first.
func (c *client) messages(to string) []message {
	c.Helper()
	var out struct {
		Messages []message `json:"messages"`
	}
	c.fetchInbox("/messages?to="+url.QueryEscape(to), &out)
	return out.Messages
}

func (c *client) fetchInbox(path string, out any) {
	c.Helper()
	body, status, err := fetch(c.Context(), s.inbox+path)
	if err == nil {
		err = json.Unmarshal([]byte(body), out)
	}
	if err != nil || status != http.StatusOK {
		c.Fatalf("notification service %s: %d %v", path, status, err)
	}
}

// message waits for a message of the type to the address that this client has not taken yet, and
// takes the oldest.
func (c *client) message(to, typ string) message {
	c.Helper()
	var got message
	eventually(c.T, sendLimit, "a "+typ+" to "+to, func() bool {
		for _, m := range slices.Backward(c.messages(to)) {
			if m.Type == typ && !c.used[m.RequestID] {
				got = m
				return true
			}
		}
		return false
	})
	c.used[got.RequestID] = true
	if c.seen != nil {
		c.seen.message(got)
	}
	return got
}

// code waits for a message as message does, and returns its code.
func (c *client) code(to, typ string) string {
	c.Helper()
	code, _ := c.message(to, typ).Variables["code"].(string)
	if len(code) != 6 {
		c.Fatalf("the %s to %s has no code", typ, to)
	}
	return code
}

// link waits for a message as message does, and returns the token of its link.
func (c *client) link(to, typ string) string {
	c.Helper()
	link, _ := c.message(to, typ).Variables["link"].(string)
	_, token, ok := strings.Cut(link, "#token=")
	if !ok || !strings.HasPrefix(link, "http://localhost:3000/account/") {
		c.Fatalf("the %s to %s has the link %q", typ, to, link)
	}
	return token
}

// requests returns the delivery requests as the notification service received them.
func (c *client) requests() []string {
	c.Helper()
	var out struct {
		Requests []json.RawMessage `json:"requests"`
	}
	c.fetchInbox("/requests", &out)
	list := make([]string, len(out.Requests))
	for i, r := range out.Requests {
		list[i] = string(r)
	}
	return list
}

// random returns n random bytes in hexadecimal, for values nobody else has.
func random(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails
	return hex.EncodeToString(b)
}

// wrongCode is a six-digit code other than code.
func wrongCode(code string) string {
	if code == "000000" {
		return "000001"
	}
	return "000000"
}

func path(format string, args ...any) string { return fmt.Sprintf(format, args...) }

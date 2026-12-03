package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

// The callers of the resolver tests: one with delivery:resolve, one without.
const (
	testNotifier = "spiffe://cluster.local/ns/test/sa/notifier"
	testOther    = "spiffe://cluster.local/ns/test/sa/other"
)

// withResolverCallers adds the two callers to the example's service_auth.callers.
func withResolverCallers(t *testing.T, cfg string) string {
	t.Helper()
	const line = "  callers:                                # scopes by service identity; no default\n"
	if !strings.Contains(cfg, line) {
		t.Fatalf("the example has no %q; update the test", line)
	}
	return strings.Replace(cfg, line, line+
		"    - identity: "+testNotifier+"\n      scopes: [delivery:resolve]\n"+
		"    - identity: "+testOther+"\n      scopes: [directory:read]\n", 1)
}

// hook calls the resolver hook as identity (none: no identity header) from the loopback sidecar,
// and checks the exchange against the contract.
func (s regServer) hook(t *testing.T, identity, body string) answer {
	t.Helper()
	build := func(base string) *http.Request {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/v1/hooks/delivery/resolve",
			strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Auth1-Actor", "test")
		if identity != "" {
			req.Header.Set("X-Forwarded-Client-Cert", "Hash=abc;URI="+identity)
		}
		return req
	}
	resp, err := http.DefaultClient.Do(build(s.api))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	apitest.New(t).Check(t, build(""), resp)
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	a := answer{status: resp.StatusCode, header: resp.Header, raw: raw}
	if err := json.Unmarshal(raw, &a.body); err != nil {
		t.Fatalf("hook body %s: %v", raw, err)
	}
	return a
}

// sent is what auth1 stored for a captured message: its request id, type and references.
type sent struct {
	requestID, typ string
	recipient      string
	vars           map[string]string // variable name -> reference
}

// sentOf reads the outbox row of the captured message m.
func (s regServer) sentOf(t *testing.T, m map[string]any) sent {
	t.Helper()
	id, _ := m["request_id"].(string)
	var raw []byte
	if err := s.db.QueryRowContext(t.Context(),
		"SELECT body FROM outbox WHERE destination = 'delivery' AND body->>'request_id' = $1", id).Scan(&raw); err != nil {
		t.Fatalf("outbox row %q: %v", id, err)
	}
	var b struct {
		Type      string         `json:"type"`
		Recipient string         `json:"recipient"`
		Variables map[string]any `json:"variables"`
	}
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	out := sent{requestID: id, typ: b.Type, recipient: b.Recipient, vars: map[string]string{}}
	for k, v := range b.Variables {
		if s, ok := v.(string); ok && strings.HasPrefix(s, "auth1:") {
			out.vars[k] = s
		}
	}
	return out
}

func resolveJSON(requestID, typ string, refs ...string) string {
	b, err := json.Marshal(map[string]any{"request_id": requestID, "type": typ, "references": refs})
	if err != nil {
		panic(err)
	}
	return string(b)
}

// values returns the answer's values, failing the test unless it is 200 with no-store.
func (a answer) values(t *testing.T) map[string]any {
	t.Helper()
	a.want(t, http.StatusOK, "")
	if a.header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q; want no-store", a.header.Get("Cache-Control"))
	}
	v, ok := a.body["values"].(map[string]any)
	if !ok {
		t.Fatalf("values = %v; want an object", a.body["values"])
	}
	return v
}

// TestResolverHook runs the hook end to end (TDD-06 §6): the references of a sent message resolve
// to what the capture adapter delivered, twice alike (T-23); a reference from another message, a
// wrong type and a used code resolve nothing (T-12, I-20); callers need delivery:resolve; each call
// is audited without values and counted.
func TestResolverHook(t *testing.T) {
	s := startRegServerEdit(t, withResolverCallers)
	flowID, handle := s.register(t, `{"email":"ada@example.org","phone":"`+regPhone+`"}`)
	sms := s.messages(t, regPhone, 1)[0]
	email := s.messages(t, "ada@example.org", 1)[0]
	code := variable(t, sms, "code")
	phone, mail := s.sentOf(t, sms), s.sentOf(t, email)

	body := resolveJSON(phone.requestID, phone.typ, phone.recipient, phone.vars["code"])
	got := s.hook(t, testNotifier, body).values(t)
	if len(got) != 2 || got[phone.recipient] != regPhone || got[phone.vars["code"]] != code {
		t.Errorf("phone message values = %v; want the phone and its code", got)
	}
	again := s.hook(t, testNotifier, body).values(t)
	if len(again) != 2 || again[phone.vars["code"]] != code || again[phone.recipient] != regPhone {
		t.Errorf("resolved again = %v; want the same values", again)
	}

	link := s.hook(t, testNotifier, resolveJSON(mail.requestID, mail.typ, mail.vars["link"])).values(t)
	if want := variable(t, email, "link"); link[mail.vars["link"]] != want ||
		!strings.HasPrefix(want, "https://www.example.com/account/verify#token=") {
		t.Errorf("link = %v; want the captured %q under /verify", link, want)
	}

	if got := s.hook(t, testNotifier, resolveJSON(phone.requestID, phone.typ, mail.vars["link"])).values(t); len(got) != 0 {
		t.Errorf("another message's link resolved through the phone message: %v", got)
	}
	if got := s.hook(t, testNotifier, resolveJSON(phone.requestID, mail.typ, phone.vars["code"])).values(t); len(got) != 0 {
		t.Errorf("a wrong type resolved: %v", got)
	}
	unknown := flowID + ":9"
	if got := s.hook(t, testNotifier, resolveJSON(unknown, phone.typ, phone.vars["code"])).values(t); len(got) != 0 {
		t.Errorf("a request id auth1 did not send resolved: %v", got)
	}
	var unknownAudits int
	if err := s.db.QueryRowContext(t.Context(), `SELECT count(*) FROM auth_audit WHERE action = 'delivery.resolve'
		AND account_id IS NULL AND outcome = 'failure' AND details->>'request_id' = $1`, unknown).Scan(&unknownAudits); err != nil {
		t.Fatal(err)
	}
	if unknownAudits != 1 {
		t.Errorf("%d failure audits with no account for the unknown request id; want 1", unknownAudits)
	}

	s.verify(t, flowID, handle, code).want(t, http.StatusOK, "")
	got = s.hook(t, testNotifier, body).values(t)
	if _, ok := got[phone.vars["code"]]; ok || got[phone.recipient] != regPhone {
		t.Errorf("after the code was used: %v; want the phone only", got)
	}

	s.hook(t, testOther, body).want(t, http.StatusForbidden, "CALLER_NOT_ALLOWED")
	s.hook(t, "", body).want(t, http.StatusUnauthorized, "TOKEN_INVALID")

	rows, err := s.db.QueryContext(t.Context(),
		"SELECT actor_kind, actor_id, on_behalf, outcome, details::text FROM auth_audit WHERE action = 'delivery.resolve' ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	n := 0
	for rows.Next() {
		var kind, actor, behalf, outcome, details string
		if err := rows.Scan(&kind, &actor, &behalf, &outcome, &details); err != nil {
			t.Fatal(err)
		}
		n++
		if kind != "service" || actor != testNotifier || behalf != "test" {
			t.Errorf("audit row %s %s %s; want the notifier for test", kind, actor, behalf)
		}
		for _, value := range []string{code, regPhone, "ada@example.org", "#token="} {
			if strings.Contains(details, value) {
				t.Errorf("audit details %s hold a value", details)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if n != 7 {
		t.Errorf("%d delivery.resolve audit rows; want 7, one per answered call", n)
	}

	_, metrics := get(t, s.metrics+"/metrics")
	for _, result := range []string{"ok", "partial", "denied"} {
		found := false
		for _, line := range strings.Split(metrics, "\n") {
			found = found || (strings.HasPrefix(line, "auth1_resolver_requests_total{") &&
				strings.Contains(line, `result="`+result+`"`))
		}
		if !found {
			t.Errorf("/metrics has no auth1_resolver_requests_total with result %q", result)
		}
	}
}

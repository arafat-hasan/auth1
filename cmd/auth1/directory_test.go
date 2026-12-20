package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

// The directory callers: full holds directory:read and directory:read:identifiers, plain only
// directory:read, and none neither.
const (
	dirFull  = "spiffe://cluster.local/ns/test/sa/support"
	dirPlain = "spiffe://cluster.local/ns/test/sa/reports"
	dirNone  = "spiffe://cluster.local/ns/test/sa/notifier"
)

// withDirectoryCallers adds the three callers to the example's service_auth.callers.
func withDirectoryCallers(t *testing.T, cfg string) string {
	t.Helper()
	const line = "  callers:                                # scopes by service identity; no default\n"
	if !strings.Contains(cfg, line) {
		t.Fatalf("the example has no %q; update the test", line)
	}
	return strings.Replace(cfg, line, line+
		"    - identity: "+dirFull+"\n      scopes: [directory:read, directory:read:identifiers]\n"+
		"    - identity: "+dirPlain+"\n      scopes: [directory:read]\n"+
		"    - identity: "+dirNone+"\n      scopes: [delivery:resolve]\n", 1)
}

// startDirServer is serve with the directory callers and room for many registrations.
func startDirServer(t *testing.T) regServer {
	t.Helper()
	return startRegServerEdit(t, withDirectoryCallers,
		"AUTH1_RATE_LIMITS_REGISTRATION_IP_LIMIT=100", "AUTH1_RATE_LIMITS_SEND_IP_LIMIT=100",
		"AUTH1_RATE_LIMITS_VERIFY_IP_LIMIT=100")
}

// directory posts body to the directory operation op as the mesh identity (from the loopback
// sidecar), or with the bearer token when identity starts with "Bearer ", and checks the exchange
// against the contract.
func directory(t *testing.T, api, identity, op, body string) answer {
	t.Helper()
	build := func(base string) *http.Request {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/v1/directory/accounts/"+op,
			strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Auth1-Actor", "staff:7f3c")
		if tok, ok := strings.CutPrefix(identity, "Bearer "); ok {
			req.Header.Set("Authorization", "Bearer "+tok)
		} else {
			req.Header.Set("X-Forwarded-Client-Cert", "Hash=abc;URI="+identity)
		}
		return req
	}
	resp, err := http.DefaultClient.Do(build(api))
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
		t.Fatalf("directory %s: body %s: %v", op, raw, err)
	}
	return a
}

// pendingWithUnverifiedPhone registers an account with an email and a phone and verifies the
// email only, through its link. It returns the account's id.
func pendingWithUnverifiedPhone(t *testing.T, s regServer, email, phone string) string {
	t.Helper()
	flowID, _ := s.register(t, `{"email":"`+email+`","phone":"`+phone+`"}`)
	link := linkToken(t, s.messages(t, strings.ToLower(email), 1)[0])
	s.post(t, "/v1/verification-links/confirm", `{"token":"`+link+`"}`).want(t, http.StatusOK, "")
	var id string
	if err := s.db.QueryRowContext(t.Context(), "SELECT account_id FROM flows WHERE id = $1", flowID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// accounts returns the answer's accounts.
func (a answer) accounts(t *testing.T) []map[string]any {
	t.Helper()
	raw, ok := a.body["accounts"].([]any)
	if !ok {
		t.Fatalf("answer %s has no accounts", a.raw)
	}
	out := make([]map[string]any, len(raw))
	for i, r := range raw {
		out[i] = r.(map[string]any)
	}
	return out
}

// TestDirectoryAPISearchUnverifiedPhone is T-11's first half: a phone only unverified finds
// nothing, while the account's verified email finds it, with values for a caller allowed them.
func TestDirectoryAPISearchUnverifiedPhone(t *testing.T) {
	s := startDirServer(t)
	id := pendingWithUnverifiedPhone(t, s, "Ada@Example.org", "+44 7400 123456")

	a := directory(t, s.api, dirFull, "search", `{"identifier":{"type":"phone","value":"+44 7400 123456"}}`)
	a.want(t, http.StatusOK, "")
	if got := a.accounts(t); len(got) != 0 {
		t.Errorf("search by an unverified phone found %v", got)
	}

	a = directory(t, s.api, dirFull, "search", `{"identifier":{"type":"email","value":" ADA@example.org "}}`)
	a.want(t, http.StatusOK, "")
	got := a.accounts(t)
	if len(got) != 1 || got[0]["account_id"] != id || got[0]["status"] != "pending" {
		t.Fatalf("search by the verified email = %s", a.raw)
	}
	ids, _ := got[0]["identifiers"].([]any)
	values := map[string]any{}
	for _, i := range ids {
		m := i.(map[string]any)
		values[m["type"].(string)] = m["value"]
		if m["type"] == "phone" && m["verified"] != false {
			t.Errorf("phone identifier %v, want unverified", m)
		}
	}
	if values["email"] != "ada@example.org" || values["phone"] != "+447400123456" {
		t.Errorf("identifier values = %v", values)
	}

	a = directory(t, s.api, dirFull, "search", `{"identifier":{"type":"email","value":"not an address"}}`)
	a.want(t, http.StatusOK, "")
	if got := a.accounts(t); len(got) != 0 {
		t.Errorf("a value that does not normalise found %v", got)
	}
}

// TestDirectoryAPIWithoutIdentifiersScope is T-11's second half: without
// directory:read:identifiers, no operation answers a record with identifiers.
func TestDirectoryAPIWithoutIdentifiersScope(t *testing.T) {
	s := startDirServer(t)
	id := pendingWithUnverifiedPhone(t, s, "bob@example.org", "+44 7400 123457")
	for op, body := range map[string]string{
		"batch-get": `{"ids":["` + id + `"]}`,
		"search":    `{"identifier":{"type":"email","value":"bob@example.org"}}`,
		"list":      `{}`,
	} {
		a := directory(t, s.api, dirPlain, op, body)
		a.want(t, http.StatusOK, "")
		got := a.accounts(t)
		if len(got) != 1 || got[0]["account_id"] != id {
			t.Fatalf("%s: %s", op, a.raw)
		}
		if _, ok := got[0]["identifiers"]; ok || strings.Contains(string(a.raw), "bob@example.org") ||
			strings.Contains(string(a.raw), "7400123457") {
			t.Errorf("%s: a record with identifiers without the scope: %s", op, a.raw)
		}
	}
}

// TestDirectoryAPIListPaging pages through the accounts, then reuses a cursor with other filters:
// VALIDATION_FAILED on cursor.
func TestDirectoryAPIListPaging(t *testing.T) {
	s := startDirServer(t)
	var want []string
	for _, e := range []string{"p1", "p2", "p3", "p4", "p5"} {
		flowID, _ := s.register(t, `{"email":"`+e+`@example.org"}`)
		var id string
		if err := s.db.QueryRowContext(t.Context(), "SELECT account_id FROM flows WHERE id = $1", flowID).Scan(&id); err != nil {
			t.Fatal(err)
		}
		want = append(want, id)
	}
	var got []string
	body := `{"statuses":["pending"],"limit":2}`
	var cursors []string
	for page := 0; page < 5; page++ {
		a := directory(t, s.api, dirPlain, "list", body)
		a.want(t, http.StatusOK, "")
		for _, acc := range a.accounts(t) {
			got = append(got, acc["account_id"].(string))
		}
		next, _ := a.body["next_cursor"].(string)
		if next == "" {
			break
		}
		cursors = append(cursors, next)
		body = `{"statuses":["pending"],"limit":2,"cursor":"` + next + `"}`
	}
	if strings.Join(got, ",") != strings.Join(want, ",") || len(cursors) != 2 {
		t.Fatalf("listed %v with %d cursors; want %v in three pages", got, len(cursors), want)
	}

	a := directory(t, s.api, dirPlain, "list", `{"statuses":["active"],"limit":2,"cursor":"`+cursors[0]+`"}`)
	a.want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	if !strings.Contains(string(a.raw), `"field":"cursor"`) {
		t.Errorf("refusal %s does not name the cursor", a.raw)
	}
	directory(t, s.api, dirPlain, "list", `{"statuses":["pending"],"cursor":"`+cursors[0]+`x"}`).
		want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
}

// TestDirectoryAPIAudit: one auth_audit row per call, with the caller, the actor and the count,
// and no identifier value, search term or account id anywhere in the row.
func TestDirectoryAPIAudit(t *testing.T) {
	s := startDirServer(t)
	id := pendingWithUnverifiedPhone(t, s, "carol@example.org", "+44 7400 123458")
	directory(t, s.api, dirFull, "batch-get", `{"ids":["`+id+`","0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7a8b"]}`).want(t, http.StatusOK, "")
	directory(t, s.api, dirFull, "search", `{"identifier":{"type":"email","value":"carol@example.org"}}`).want(t, http.StatusOK, "")
	directory(t, s.api, dirPlain, "list", `{"limit":5}`).want(t, http.StatusOK, "")
	directory(t, s.api, dirPlain, "list", `{"cursor":"bad"}`).want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")

	rows, err := s.db.QueryContext(t.Context(), `SELECT row_to_json(a)::text FROM auth_audit a
		WHERE action LIKE 'directory_%' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got []map[string]any
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		for _, leak := range []string{"carol", "example.org", "7400123458", id} {
			if strings.Contains(raw, leak) {
				t.Errorf("audit row holds %q: %s", leak, raw)
			}
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatal(err)
		}
		got = append(got, m)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	type row struct{ action, actor, outcome, details string }
	want := []row{
		{"directory_batch_get", dirFull, "success", `{"count":1,"not_found":1,"requested":2,"values":true}`},
		{"directory_search", dirFull, "success", `{"count":1,"values":true}`},
		{"directory_list", dirPlain, "success", `{"count":1,"values":false}`},
		{"directory_list", dirPlain, "failure", `{"code":"VALIDATION_FAILED"}`},
	}
	if len(got) != len(want) {
		t.Fatalf("%d directory audit rows; want %d: %v", len(got), len(want), got)
	}
	for i, w := range want {
		g := got[i]
		details, _ := json.Marshal(g["details"])
		if g["action"] != w.action || g["actor_kind"] != "service" || g["actor_id"] != w.actor ||
			g["on_behalf"] != "staff:7f3c" || g["outcome"] != w.outcome || string(details) != w.details || g["account_id"] != nil {
			t.Errorf("row %d = %v; want %+v", i, g, w)
		}
	}
}

// TestDirectoryAPIScope: a caller without directory:read is refused before the directory.
func TestDirectoryAPIScope(t *testing.T) {
	s := startDirServer(t)
	directory(t, s.api, dirNone, "list", `{}`).want(t, http.StatusForbidden, "CALLER_NOT_ALLOWED")
	var n int
	if err := s.db.QueryRowContext(t.Context(), "SELECT count(*) FROM auth_audit WHERE action LIKE 'directory_%'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d directory audit rows for a refused caller", n)
	}
}

// TestDirectoryAPIClientCredentials: a client-credentials token with directory:read reads the
// directory, without values, audited under the client id.
func TestDirectoryAPIClientCredentials(t *testing.T) {
	s := startCCServer(t, "")
	id := s.account(t, "dora@example.org")
	form := assertionForm(s.client.Mint(t, tokenEndpoint, time.Now()))
	form.Set("scope", "directory:read")
	tok := s.token(t, form)
	tok.want(t, http.StatusOK, "")
	a := directory(t, s.api, "Bearer "+tok.body["access_token"].(string), "batch-get", `{"ids":["`+id.String()+`"]}`)
	a.want(t, http.StatusOK, "")
	if got := a.accounts(t); len(got) != 1 || got[0]["identifiers"] != nil || got[0]["status"] != "active" {
		t.Errorf("batch-get = %s", a.raw)
	}
	var actor string
	if err := s.db.QueryRowContext(t.Context(),
		"SELECT actor_id FROM auth_audit WHERE action = 'directory_batch_get'").Scan(&actor); err != nil || actor != "reports" {
		t.Errorf("audit actor = %q, %v; want reports", actor, err)
	}
}

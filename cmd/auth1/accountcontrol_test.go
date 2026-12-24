package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

// The account control callers: full holds both write scopes and directory:read:identifiers, none
// holds neither write scope.
const (
	ctlFull = "spiffe://cluster.local/ns/test/sa/backoffice"
	ctlNone = "spiffe://cluster.local/ns/test/sa/reports"
)

// withControlCallers adds the native client and the two callers to the example.
func withControlCallers(t *testing.T, cfg string) string {
	t.Helper()
	const line = "  callers:                                # scopes by service identity; no default\n"
	out := strings.Replace(cfg, line, line+
		"    - identity: "+ctlFull+"\n      scopes: [accounts:status:write, accounts:roles:write, directory:read, directory:read:identifiers]\n"+
		"    - identity: "+ctlNone+"\n      scopes: [directory:read]\n", 1)
	out = strings.Replace(out, "\nidentifiers:", "\n"+nativeClient+"\nidentifiers:", 1)
	if !strings.Contains(out, ctlFull) || !strings.Contains(out, "id: native") {
		t.Fatal("the example's callers or clients section changed; update the test")
	}
	return out
}

// controlServer is serve with the account control callers. Every exchange is checked with one
// contract validator, which takes over a second to build under -race.
type controlServer struct {
	signInServer
	v *apitest.Validator
}

// write calls the operation op on the account as identity, under key; an empty op closes it.
func (s controlServer) write(t *testing.T, identity, key string, id uuid.UUID, op, body string) answer {
	t.Helper()
	method, path := http.MethodPost, "/v1/accounts/"+id.String()+"/"+op
	switch op {
	case "status", "roles":
		method = http.MethodPut
	case "": // the account itself: close it
		method, path = http.MethodDelete, "/v1/accounts/"+id.String()
	}
	build := func(base string) *http.Request {
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(context.Background(), method, base+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Idempotency-Key", key)
		req.Header.Set("Auth1-Actor", "staff:7f3c")
		req.Header.Set("X-Forwarded-Client-Cert", "Hash=abc;URI="+identity)
		return req
	}
	resp, err := http.DefaultClient.Do(build(s.api))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	s.v.Check(t, build(""), resp)
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	a := answer{status: resp.StatusCode, header: resp.Header, raw: raw}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &a.body); err != nil {
			t.Fatalf("%s: body %s: %v", op, raw, err)
		}
	}
	return a
}

// events returns the types of the account's events, in order.
func (s controlServer) events(t *testing.T, id uuid.UUID) []string {
	t.Helper()
	var raw []byte
	if err := s.db.QueryRowContext(t.Context(), `SELECT coalesce(json_agg(type ORDER BY account_version), '[]')
		FROM outbox WHERE destination = 'event' AND subject = $1`, id.String()).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	out := []string{}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func refreshBody(tok string) refreshReq { return refreshReq{body: `{"refresh_token":"` + tok + `"}`} }

// TestAccountControlAPI runs account control through serve, on one server for every subtest, each
// with accounts of its own: a serve start costs seconds under -race.
func TestAccountControlAPI(t *testing.T) {
	s := controlServer{signInServer: signInServer{regServer: startRegServerEdit(t, withControlCallers,
		"AUTH1_RATE_LIMITS_REGISTRATION_IP_LIMIT=100", "AUTH1_RATE_LIMITS_SIGN_IN_IP_LIMIT=1000",
		"AUTH1_RATE_LIMITS_SEND_IP_LIMIT=100", "AUTH1_RATE_LIMITS_VERIFY_IP_LIMIT=100")}, v: apitest.New(t)}
	t.Run("T25", s.testT25)
	t.Run("T13", s.testT13)
	t.Run("RoleRemovalRevokes", s.testRoleRemovalRevokes)
	t.Run("SuspendTakesEffect", s.testSuspendTakesEffect)
	t.Run("RevokeSessions", s.testRevokeSessions)
	t.Run("Idempotent", s.testIdempotent)
	t.Run("Scopes", s.testScopes)
}

// TestRoleRemovalKeepsSessionsAPI: with roles.revoke_sessions_on_removal off, removing a role leaves
// the sessions live.
func TestRoleRemovalKeepsSessionsAPI(t *testing.T) {
	s := controlServer{signInServer: signInServer{regServer: startRegServerEdit(t, withControlCallers,
		"AUTH1_ROLES_REVOKE_SESSIONS_ON_REMOVAL=false")}, v: apitest.New(t)}
	id := s.account(t, "kept@example.org")
	_, rt := s.nativeTokens(t, "kept@example.org")
	s.write(t, ctlFull, "rk-1", id, "roles", `{"roles":["user","admin"]}`).want(t, http.StatusOK, "")
	s.write(t, ctlFull, "rk-2", id, "roles", `{"roles":["user"]}`).want(t, http.StatusOK, "")
	s.refresh(t, refreshBody(rt)).want(t, http.StatusOK, "")
}

// testT25: each cell of SDD §8.1 for the statuses PUT accepts, a no-op and the refused transitions
// among them.
func (s controlServer) testT25(t *testing.T) {
	to := []account.Status{account.StatusActive, account.StatusSuspended, account.StatusBanned}
	for _, from := range account.Statuses() {
		for _, st := range to {
			id := seed(t, s.regServer, "active", []string{"user"}, nil)
			if from != account.StatusActive {
				var reason any
				if account.Restricted(from) {
					reason = "admin_action"
				}
				s.exec(t, "UPDATE accounts SET status = $1, status_reason = $2 WHERE id = $3", string(from), reason, id)
			}
			body := `{"status":"` + string(st) + `"}`
			if st != account.StatusActive {
				body = `{"status":"` + string(st) + `","reason_code":"policy_violation"}`
			}
			a := s.write(t, ctlFull, "t25-"+string(from)+"-"+string(st), id, "status", body)
			wantEvents := []string{}
			if from == account.StatusPending || from == account.StatusDeleted {
				if a.status != http.StatusConflict || a.body["code"] != "STATUS_TRANSITION_INVALID" {
					t.Errorf("%s to %s: %d %s, want 409 STATUS_TRANSITION_INVALID", from, st, a.status, a.raw)
				}
			} else {
				if a.status != http.StatusOK || a.body["status"] != string(st) {
					t.Errorf("%s to %s: %d %s, want 200", from, st, a.status, a.raw)
				}
				if from != st || st != account.StatusActive {
					wantEvents = append(wantEvents, "account.status_changed")
				}
			}
			if diff := cmp.Diff(wantEvents, s.events(t, id)); diff != "" {
				t.Errorf("%s to %s: events (-want +got):\n%s", from, st, diff)
			}
		}
	}
}

// testT13: a token carries only the roles the client allows, and an account left with none of them
// cannot sign in (SDD D-6).
func (s controlServer) testT13(t *testing.T) {
	id := s.account(t, "t13@example.org")
	a := s.write(t, ctlFull, "t13-1", id, "roles", `{"roles":["admin","user"]}`)
	a.want(t, http.StatusOK, "")
	if !cmp.Equal(a.body["roles"], []any{"admin", "user"}) {
		t.Errorf("record roles %v", a.body["roles"])
	}
	tok, rt := s.nativeTokens(t, "t13@example.org")
	if got := claims(t, tok)["roles"]; !cmp.Equal(got, []any{"user"}) {
		t.Errorf("token roles %v, want [user]: the client does not allow admin", got)
	}
	r := s.refresh(t, refreshBody(rt))
	r.want(t, http.StatusOK, "")
	if got := claims(t, r.body["access_token"].(string))["roles"]; !cmp.Equal(got, []any{"user"}) {
		t.Errorf("refreshed token roles %v, want [user]", got)
	}

	s.write(t, ctlFull, "t13-2", id, "roles", `{"roles":["admin"]}`).want(t, http.StatusOK, "")
	s.signIn(t, "native", "t13@example.org", regPassword, "").want(t, http.StatusForbidden, "ROLE_NOT_PERMITTED")
}

// testRoleRemovalRevokes: with roles.revoke_sessions_on_removal (the example's), removing a role
// ends every session, though the account keeps one the client allows; adding one ends none.
func (s controlServer) testRoleRemovalRevokes(t *testing.T) {
	id := s.account(t, "removal@example.org")
	tok, rt := s.nativeTokens(t, "removal@example.org")
	s.write(t, ctlFull, "rr-1", id, "roles", `{"roles":["user","admin"]}`).want(t, http.StatusOK, "")
	r := s.refresh(t, refreshBody(rt))
	r.want(t, http.StatusOK, "")
	rt = r.body["refresh_token"].(string)

	s.write(t, ctlFull, "rr-2", id, "roles", `{"roles":["user"]}`).want(t, http.StatusOK, "")
	s.refresh(t, refreshBody(rt)).want(t, http.StatusUnauthorized, "SESSION_INVALID")
	wantInvalidToken(t, s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: tok}))
	ev := s.events(t, id)
	if want := []string{"account.roles_changed", "account.roles_changed", "account.sessions_revoked"}; !cmp.Equal(want, ev[len(ev)-3:]) {
		t.Errorf("events %v, want them to end with %v", ev, want)
	}
	s.write(t, ctlFull, "rr-3", id, "roles", `{"roles":["user","owner"]}`).want(t, http.StatusUnprocessableEntity, "ROLE_UNKNOWN")
}

// testSuspendTakesEffect: a suspension restricts the account's very next request and its next
// refresh, its sessions kept; reactivating it lifts both.
func (s controlServer) testSuspendTakesEffect(t *testing.T) {
	id := s.account(t, "suspend@example.org")
	tok, rt := s.nativeTokens(t, "suspend@example.org")
	a := s.write(t, ctlFull, "s-1", id, "status", `{"status":"suspended","reason_code":"admin_action","until":"2099-01-01T00:00:00Z"}`)
	a.want(t, http.StatusOK, "")
	if a.body["status_until"] != "2099-01-01T00:00:00Z" || a.body["status_reason"] != "admin_action" {
		t.Errorf("record %s", a.raw)
	}
	if _, ok := a.body["identifiers"]; ok {
		t.Errorf("record %s has identifiers, though the caller may read them: writes never answer with them", a.raw)
	}
	me := s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: tok})
	me.want(t, http.StatusOK, "")
	if me.body["status"] != "suspended" {
		t.Errorf("me %s", me.raw)
	}
	patch := meReq{method: http.MethodPatch, path: "/v1/me", token: tok, body: `{"display_name":"X"}`}
	s.call(t, patch).want(t, http.StatusForbidden, "ACCOUNT_RESTRICTED")
	r := s.refresh(t, refreshBody(rt))
	r.want(t, http.StatusOK, "")
	if c := claims(t, r.body["access_token"].(string)); c["status"] != "suspended" || c["aud"] != "https://id.example.com" {
		t.Errorf("refreshed claims %v, want a restricted token", c)
	}

	s.write(t, ctlFull, "s-2", id, "status", `{"status":"active"}`).want(t, http.StatusOK, "")
	s.call(t, patch).want(t, http.StatusOK, "")
	r = s.refresh(t, refreshBody(r.body["refresh_token"].(string)))
	r.want(t, http.StatusOK, "")
	full := claims(t, tok)
	if c := claims(t, r.body["access_token"].(string)); c["status"] != "active" || !cmp.Equal(c["aud"], full["aud"]) ||
		!cmp.Equal(c["roles"], []any{"user"}) {
		t.Errorf("claims refreshed after reactivation %v, want a full token again", c)
	}
}

// testRevokeSessions: every session ends, and the user is told.
func (s controlServer) testRevokeSessions(t *testing.T) {
	id := s.account(t, "revoke@example.org")
	_, rt := s.nativeTokens(t, "revoke@example.org")
	s.write(t, ctlFull, "rs-1", id, "sessions/revoke", "").want(t, http.StatusNoContent, "")
	s.refresh(t, refreshBody(rt)).want(t, http.StatusUnauthorized, "SESSION_INVALID")
	// The registration's link, and the notice.
	msgs := s.messages(t, "revoke@example.org", 2)
	if !slices.ContainsFunc(msgs, func(m map[string]any) bool {
		vars, _ := m["variables"].(map[string]any)
		return m["type"] == "auth.notice_sessions_revoked" && vars["reason"] == "service_revoked"
	}) {
		t.Errorf("messages %v, want the sessions-revoked notice", msgs)
	}
}

// testIdempotent: a retry answers the first response and changes nothing (I-9), whatever happened
// since; its key with another body is refused.
func (s controlServer) testIdempotent(t *testing.T) {
	id := seed(t, s.regServer, "active", []string{"user"}, nil)
	const suspend = `{"status":"suspended","reason_code":"admin_action"}`
	first := s.write(t, ctlFull, "i-1", id, "status", suspend)
	first.want(t, http.StatusOK, "")
	s.write(t, ctlFull, "i-2", id, "status", `{"status":"active"}`).want(t, http.StatusOK, "")
	again := s.write(t, ctlFull, "i-1", id, "status", suspend)
	if again.status != first.status || string(again.raw) != string(first.raw) {
		t.Errorf("replay %d %s, want %s", again.status, again.raw, first.raw)
	}
	var status string
	if err := s.db.QueryRowContext(t.Context(), "SELECT status FROM accounts WHERE id = $1", id).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if n := len(s.events(t, id)); n != 2 || status != "active" {
		t.Errorf("after the replay: %d events, status %s; want 2 and active", n, status)
	}
	s.write(t, ctlFull, "i-1", id, "status", `{"status":"banned","reason_code":"admin_action"}`).
		want(t, http.StatusUnprocessableEntity, "IDEMPOTENCY_KEY_REUSED")
}

// testScopes: a caller without the operation's scope changes nothing.
func (s controlServer) testScopes(t *testing.T) {
	id := seed(t, s.regServer, "active", []string{"user"}, nil)
	for op, body := range map[string]string{"status": `{"status":"banned","reason_code":"admin_action"}`,
		"roles": `{"roles":[]}`, "sessions/revoke": ""} {
		s.write(t, ctlNone, "scope-"+op, id, op, body).want(t, http.StatusForbidden, "CALLER_NOT_ALLOWED")
	}
	if ev := s.events(t, id); len(ev) != 0 {
		t.Errorf("events %v after refused calls", ev)
	}
}

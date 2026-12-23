package main

// The operations of the product's support, through serve: closing an account, resetting its second
// factor and changing a lost email (TDD-05 §6, TDD-03 §6, TDD-02 §7.2).

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

const (
	closeOp  = "" // DELETE on the account itself
	resetOp  = "mfa/reset"
	changeOp = "identifier-changes"

	ctlSupport  = "spiffe://cluster.local/ns/test/sa/support" // holds the three scopes
	scopeCaller = "spiffe://cluster.local/ns/test/sa/only-"   // + a scope, each ':' a '-': holds it alone
)

// supportScopes is the scope of each operation, as the contract's x-auth1-scope.
var supportScopes = map[string]string{closeOp: "accounts:delete", resetOp: "accounts:mfa:reset", changeOp: "accounts:identifiers:write"}

func onlyCaller(scope string) string { return scopeCaller + strings.ReplaceAll(scope, ":", "-") }

func changeBody(client, email string) string {
	return `{"client_id":"` + client + `","identifier":{"type":"email","value":"` + email + `"}}`
}

// withSupportCallers adds the secure client, the account control callers, ctlSupport and a caller for
// each scope alone to the example.
func withSupportCallers(t *testing.T, cfg string) string {
	t.Helper()
	out := withControlCallers(t, withSecureClient(t, cfg))
	entry := func(identity, scopes string) string {
		return "    - identity: " + identity + "\n      scopes: [" + scopes + "]\n"
	}
	var all []string
	var callers strings.Builder
	for _, scope := range supportScopes {
		all = append(all, scope)
		callers.WriteString(entry(onlyCaller(scope), scope))
	}
	callers.WriteString(entry(ctlSupport, strings.Join(all, ", ")))
	at := entry(ctlNone, "directory:read")
	if !strings.Contains(out, at) {
		t.Fatal("withControlCallers changed; update the test")
	}
	return strings.Replace(out, at, at+callers.String(), 1)
}

// TestSupportOperationsAPI runs the operations on one server, each subtest with accounts of its own.
func TestSupportOperationsAPI(t *testing.T) {
	s := controlServer{signInServer: signInServer{regServer: startRegServerEdit(t, withSupportCallers,
		"AUTH1_RATE_LIMITS_REGISTRATION_IP_LIMIT=100", "AUTH1_RATE_LIMITS_SIGN_IN_IP_LIMIT=1000",
		"AUTH1_RATE_LIMITS_SEND_IP_LIMIT=100", "AUTH1_RATE_LIMITS_VERIFY_IP_LIMIT=100")}, v: apitest.New(t)}
	t.Run("T27", s.testT27)
	t.Run("T33", s.testT33)
	t.Run("Change", s.testSupportChange)
	t.Run("Scopes", s.testSupportScopes)
	t.Run("Replay", s.testSupportReplay)
}

// testT27 is T-27: a closed account has no session and cannot sign in, and its email registers
// again as another account.
func (s controlServer) testT27(t *testing.T) {
	const email = "t27@example.org"
	id := s.account(t, email)
	tok, rt := s.nativeTokens(t, email)
	s.write(t, ctlSupport, "t27", id, closeOp, "").want(t, http.StatusNoContent, "")

	s.refresh(t, refreshBody(rt)).want(t, http.StatusUnauthorized, "SESSION_INVALID")
	wantInvalidToken(t, s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: tok}))
	s.signIn(t, "native", email, regPassword, "").want(t, http.StatusUnauthorized, "INVALID_CREDENTIALS")
	want := []map[string]any{{"account_id": id.String(), "actor": supportActor}}
	if diff := cmp.Diff(want, s.eventData(t, id, "account.deleted")); diff != "" {
		t.Errorf("account.deleted (-want +got):\n%s", diff)
	}
	s.write(t, ctlSupport, "t27-status", id, closeOp, "").want(t, http.StatusNoContent, "") // closed already
	if n := len(s.eventData(t, id, "account.deleted")); n != 1 {
		t.Errorf("%d account.deleted after closing twice, want 1", n)
	}

	s.exec(t, "UPDATE challenge_sends SET sent_at = now() - interval '5 minutes'") // past L-7
	a := s.post(t, "/v1/registrations", `{"client_id":"web","display_name":"Again","locale":"en",`+
		`"identifiers":{"email":"`+email+`"},"password":"`+regPassword+`"}`)
	a.want(t, http.StatusCreated, "")
	for end := time.Now().Add(10 * time.Second); s.countOf(t, email, "auth.email_verification_link") < 2; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no link for the second registration")
		}
	}
	s.confirmLink(t, email, "auth.email_verification_link").want(t, http.StatusOK, "")
	s.post(t, "/v1/registrations/"+a.body["flow_id"].(string)+"/complete", `{"handle":"`+a.body["handle"].(string)+`"}`).
		want(t, http.StatusOK, "")
	again, _ := s.nativeTokens(t, email)
	if sub := claims(t, again)["sub"]; sub == id.String() {
		t.Error("the email signs in to the closed account")
	}
}

var supportActor = map[string]any{"kind": "service", "id": ctlSupport, "on_behalf_of": "staff:7f3c"}

// testT33 is T-33: the reset ends the sessions and tells the user; then the optional client asks for
// the password alone, and the one that requires MFA for a new factor.
func (s controlServer) testT33(t *testing.T) {
	const email = "t33@example.org"
	id := s.account(t, email)
	_, rt := s.nativeTokens(t, email)
	s.confirmTOTP(t, id)
	s.recoveryCodes(t, id, "ABCDE12345")
	s.signIn(t, "native", email, regPassword, "").want(t, http.StatusAccepted, "MFA_REQUIRED")

	s.write(t, ctlSupport, "t33", id, resetOp, "").want(t, http.StatusNoContent, "")
	s.refresh(t, refreshBody(rt)).want(t, http.StatusUnauthorized, "SESSION_INVALID")
	if vars := s.messageOf(t, email, "auth.notice_mfa_changed")["variables"].(map[string]any); vars["change"] != "reset" {
		t.Errorf("notice variables %v, want change: reset", vars)
	}
	if n := s.count(t, "SELECT (SELECT count(*) FROM totp_factors WHERE account_id = $1) + (SELECT count(*) FROM recovery_codes WHERE account_id = $1)", id); n != 0 {
		t.Errorf("%d factors and recovery codes left", n)
	}
	want := []map[string]any{{"account_id": id.String(), "actor": supportActor}}
	if diff := cmp.Diff(want, s.eventData(t, id, "account.mfa_reset")); diff != "" {
		t.Errorf("account.mfa_reset (-want +got):\n%s", diff)
	}

	s.signIn(t, "native", email, regPassword, "").want(t, http.StatusOK, "") // mfa: optional
	a := s.signIn(t, "secure", email, regPassword, "")                       // mfa: required
	a.want(t, http.StatusAccepted, "MFA_ENROLMENT_REQUIRED")
	s.enrol(t, a.body["handle"].(string), id).want(t, http.StatusOK, "")
}

// testSupportChange: the new address's link alone changes the email; the old one is told twice.
func (s controlServer) testSupportChange(t *testing.T) {
	const email, moved = "lost@example.org", "moved@example.net"
	id := s.account(t, email)
	a := s.write(t, ctlSupport, "change", id, changeOp, changeBody("web", moved))
	a.want(t, http.StatusAccepted, "")
	if _, ok := a.body["handle"]; ok || len(a.body) != 2 {
		t.Errorf("answer %s, want the flow and its expiry alone", a.raw)
	}
	s.messageOf(t, email, "auth.notice_email_change_requested")
	c := s.confirmLink(t, moved, "auth.email_change_confirm_new")
	c.want(t, http.StatusOK, "")
	if c.body["complete"] != true {
		t.Errorf("the link answered %s, want the change complete", c.raw)
	}
	s.messageOf(t, email, "auth.notice_identifier_changed")
	s.signIn(t, "native", moved, regPassword, "").want(t, http.StatusOK, "")
	s.signIn(t, "native", email, regPassword, "").want(t, http.StatusUnauthorized, "INVALID_CREDENTIALS")
	if ev := s.eventData(t, id, "account.identifier_changed"); len(ev) != 1 || !cmp.Equal(ev[0]["actor"], any(supportActor)) {
		t.Errorf("events %v, want one by %v", ev, supportActor)
	}

	s.write(t, ctlSupport, "no-links", id, changeOp, changeBody("native", "x@example.net")).want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	s.write(t, ctlSupport, "taken", s.account(t, "other@example.org"), changeOp, changeBody("web", moved)).want(t, http.StatusConflict, "IDENTIFIER_TAKEN")
	// The address had a link a moment ago (L-7): 429, and the key is free for the retry.
	third := s.account(t, "third@example.org")
	s.write(t, ctlSupport, "first", third, changeOp, changeBody("web", "third@example.net")).want(t, http.StatusAccepted, "")
	s.write(t, ctlSupport, "second", third, changeOp, changeBody("web", "third@example.net")).want(t, http.StatusTooManyRequests, "RESEND_TOO_SOON")
	s.exec(t, "UPDATE challenge_sends SET sent_at = now() - interval '5 minutes'")
	s.write(t, ctlSupport, "second", third, changeOp, changeBody("web", "third@example.net")).want(t, http.StatusAccepted, "")
}

// testSupportScopes: each operation takes its own scope alone; every other caller is refused.
func (s controlServer) testSupportScopes(t *testing.T) {
	unknown := uuid.New()
	bodies := map[string]string{changeOp: changeBody("web", "scope@example.net")}
	for op, scope := range supportScopes {
		s.write(t, onlyCaller(scope), "scope", unknown, op, bodies[op]).want(t, http.StatusNotFound, "NOT_FOUND")
		refused := []string{ctlFull, ctlNone}
		for _, other := range supportScopes {
			if other != scope {
				refused = append(refused, onlyCaller(other))
			}
		}
		for _, c := range refused {
			if a := s.write(t, c, "scope-"+scope, unknown, op, bodies[op]); a.status != http.StatusForbidden || a.body["code"] != "CALLER_NOT_ALLOWED" {
				t.Errorf("%s by %s: %d %s, want 403 CALLER_NOT_ALLOWED", scope, c, a.status, a.raw)
			}
		}
	}
}

// testSupportReplay: a retry answers the first response and does nothing (I-9); the key for another
// request is refused.
func (s controlServer) testSupportReplay(t *testing.T) {
	id := s.account(t, "replay@example.org")
	s.confirmTOTP(t, id)
	other := changeBody("web", "other@example.net")
	for _, op := range []string{changeOp, resetOp, closeOp} { // closing last: it ends the others
		body := ""
		if op == changeOp {
			body = changeBody("web", "replay@example.net")
		}
		first := s.write(t, ctlSupport, "replay-"+op, id, op, body)
		if first.status >= 300 {
			t.Fatalf("%s: %d %s", op, first.status, first.raw)
		}
		before := s.count(t, "SELECT count(*) FROM outbox") + s.count(t, "SELECT count(*) FROM auth_audit")
		again := s.write(t, ctlSupport, "replay-"+op, id, op, body)
		if again.status != first.status || string(again.raw) != string(first.raw) {
			t.Errorf("%s replayed: %d %s, want %d %s", op, again.status, again.raw, first.status, first.raw)
		}
		if after := s.count(t, "SELECT count(*) FROM outbox") + s.count(t, "SELECT count(*) FROM auth_audit"); after != before {
			t.Errorf("%s: the replay wrote %d messages, events and audits", op, after-before)
		}
		// Another body where the operation has one, else another operation.
		s.write(t, ctlSupport, "replay-"+op, id, changeOp, other).want(t, http.StatusUnprocessableEntity, "IDEMPOTENCY_KEY_REUSED")
	}
}

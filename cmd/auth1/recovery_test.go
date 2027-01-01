package main

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/testing/fakes"
	"github.com/arafat-hasan/auth1/internal/testing/redistest"
)

const resetPassword = "a brand new passphrase"

// messageOf waits until a message of type typ to "to" is captured and returns the newest.
func (s signInServer) messageOf(t *testing.T, to, typ string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		for _, m := range s.messages(t, to, 0) {
			if m["type"] == typ {
				return m
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s message to %s", typ, to)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// countOf returns how many captured messages to "to" have type typ.
func (s signInServer) countOf(t *testing.T, to, typ string) int {
	t.Helper()
	n := 0
	for _, m := range s.messages(t, to, 0) {
		if m["type"] == typ {
			n++
		}
	}
	return n
}

// requestReset asks for a reset of email on the web client: always 202, with no body. Every
// earlier send is first moved 2 minutes back, past the per-address short window (L-7), which the
// registration's own messages to the same addresses would otherwise hold.
func (s signInServer) requestReset(t *testing.T, email string) {
	t.Helper()
	s.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '2 minutes'")
	a := s.post(t, "/v1/password-resets", fmt.Sprintf(`{"client_id":"web","value":%q}`, email))
	if a.status != http.StatusAccepted || len(a.raw) != 0 {
		t.Fatalf("request: %d %s; want 202 and no body", a.status, a.raw)
	}
}

// startReset requests a reset of email, opens its link and returns the token and start's answer.
func (s signInServer) startReset(t *testing.T, email string) (string, answer) {
	t.Helper()
	s.requestReset(t, email)
	token := linkToken(t, s.messageOf(t, email, "auth.password_reset_link"))
	a := s.post(t, "/v1/password-resets/start", `{"token":"`+token+`"}`)
	a.want(t, http.StatusOK, "")
	return token, a
}

// completeReset posts the completion with extra, the proof's members with a leading comma.
func (s signInServer) completeReset(t *testing.T, flowID, token, extra string) answer {
	t.Helper()
	return s.post(t, "/v1/password-resets/"+flowID+"/complete",
		fmt.Sprintf(`{"token":%q,"new_password":%q%s}`, token, resetPassword, extra))
}

// sessionCounts counts the account's sessions that are not revoked, and those revoked for
// password_reset.
func (s signInServer) sessionCounts(t *testing.T, id uuid.UUID) (live, reset int) {
	t.Helper()
	if err := s.db.QueryRowContext(t.Context(), `SELECT count(*) FILTER (WHERE revoked_at IS NULL),
		count(*) FILTER (WHERE revoke_reason = 'password_reset') FROM sessions WHERE account_id = $1`, id).Scan(&live, &reset); err != nil {
		t.Fatal(err)
	}
	return live, reset
}

// TestT5ThroughAPI: an account with TOTP and two sessions (its registration's and a sign-in's)
// resets its password through the API. The link alone is refused; with a TOTP code the password
// changes, every session is revoked, the notice is sent, the event is written, and the status and
// TOTP factor are unchanged.
func TestT5ThroughAPI(t *testing.T) {
	s := startSignInServer(t)
	const email = "t5@example.com"
	id := s.account(t, email)
	s.confirmTOTP(t, id)
	s.recoveryCodes(t, id, "ABCDE-FGHJK")
	s.complete(t, s.mfaHandle(t, email), recoveryFactor("ABCDE-FGHJK")).want(t, http.StatusOK, "")
	if live, _ := s.sessionCounts(t, id); live != 2 {
		t.Fatalf("%d live sessions, want 2 (the registration's and the sign-in's)", live)
	}

	token, started := s.startReset(t, email)
	if started.body["proof"] != "totp" || started.body["masked_phone"] != nil {
		t.Fatalf("start: %s; want proof totp, no phone", started.raw)
	}
	flowID := started.body["flow_id"].(string)
	s.completeReset(t, flowID, token, "").want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	a := s.completeReset(t, flowID, token, `,"second_factor":{"totp":"`+wrongTOTP()+`"}`)
	a.want(t, http.StatusBadRequest, "CODE_INVALID")
	s.completeReset(t, flowID, token, `,"second_factor":{"totp":"`+totpCode(0)+`"}`).want(t, http.StatusNoContent, "")

	if live, reset := s.sessionCounts(t, id); live != 0 || reset != 2 {
		t.Errorf("sessions: %d live, %d revoked for password_reset; want 0 and 2", live, reset)
	}
	var (
		status    string
		confirmed bool
		events    int
	)
	if err := s.db.QueryRowContext(t.Context(), `SELECT a.status, t.confirmed_at IS NOT NULL,
		(SELECT count(*) FROM outbox WHERE type = 'account.password_reset' AND subject = a.id AND body->>'second_factor' = 'totp')
		FROM accounts a JOIN totp_factors t ON t.account_id = a.id WHERE a.id = $1`, id).Scan(&status, &confirmed, &events); err != nil {
		t.Fatal(err)
	}
	if status != "active" || !confirmed || events != 1 {
		t.Errorf("status %s, TOTP confirmed %t, %d events; want active, true, 1", status, confirmed, events)
	}
	notice := s.messageOf(t, email, "auth.notice_password_changed")
	if variable(t, notice, "how") != "reset" {
		t.Errorf("notice how = %q, want reset", variable(t, notice, "how"))
	}
	// The new password signs in (to the second step), and the link is used.
	if a := s.signIn(t, "web", email, resetPassword, ""); a.status != http.StatusAccepted || a.body["code"] != "MFA_REQUIRED" {
		t.Errorf("sign-in with the new password: %d %s", a.status, a.raw)
	}
	s.post(t, "/v1/password-resets/start", `{"token":"`+token+`"}`).want(t, http.StatusGone, "CHALLENGE_CLOSED")
}

// TestT38ThroughAPI: with recovery.sms_step_up on, an account without TOTP but with a verified
// phone needs the code sent to it; an account with no phone needs nothing more than the link.
func TestT38ThroughAPI(t *testing.T) {
	s := startSignInServer(t, "AUTH1_RECOVERY_SMS_STEP_UP=true")
	const email = "t38@example.com"
	flowID, handle := s.register(t, fmt.Sprintf(`{"email":%q,"phone":%q}`, email, regPhone))
	link := linkToken(t, s.messages(t, email, 1)[0])
	s.post(t, "/v1/verification-links/confirm", `{"token":"`+link+`"}`).want(t, http.StatusOK, "")
	s.verify(t, flowID, handle, variable(t, s.messages(t, regPhone, 1)[0], "code")).want(t, http.StatusOK, "")
	s.exec(t, "UPDATE accounts SET status = 'active', status_changed_at = now() WHERE id = (SELECT account_id FROM flows WHERE id = $1)", flowID)
	s.exec(t, "INSERT INTO account_roles (account_id, role, granted_at) SELECT account_id, 'user', now() FROM flows WHERE id = $1", flowID)

	token, started := s.startReset(t, email)
	if started.body["proof"] != "sms" || started.body["masked_phone"] != "••••••••3456" {
		t.Fatalf("start: %s; want proof sms, masked phone ••••••••3456", started.raw)
	}
	resetFlow := started.body["flow_id"].(string)
	code := variable(t, s.messageOf(t, regPhone, "auth.password_reset_code"), "code")
	s.completeReset(t, resetFlow, token, "").want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	s.completeReset(t, resetFlow, token, `,"code":"`+wrong(code)+`"`).want(t, http.StatusBadRequest, "CODE_INVALID")
	s.completeReset(t, resetFlow, token, `,"code":"`+code+`"`).want(t, http.StatusNoContent, "")
	if a := s.signIn(t, "web", email, resetPassword, ""); a.status != http.StatusOK {
		t.Errorf("sign-in with the new password: %d %s", a.status, a.raw)
	}

	const plain = "nophone@example.com"
	s.account(t, plain)
	token, started = s.startReset(t, plain)
	if started.body["proof"] != "none" {
		t.Fatalf("start: %s; want proof none", started.raw)
	}
	s.completeReset(t, started.body["flow_id"].(string), token, "").want(t, http.StatusNoContent, "")
}

// TestResetLimitThroughAPI: a fourth request within the hour answers the same 202 and sends
// nothing (L-6), and so does a request for an unknown address.
func TestResetLimitThroughAPI(t *testing.T) {
	s := startSignInServer(t)
	const email = "limit@example.com"
	s.account(t, email)
	for i := range 4 {
		s.requestReset(t, email)
		if i < 3 {
			s.messageOf(t, email, "auth.password_reset_link")
		}
	}
	s.requestReset(t, "nobody@example.com")
	time.Sleep(500 * time.Millisecond) // a fourth link would have been captured by now
	if n := s.countOf(t, email, "auth.password_reset_link"); n != 3 {
		t.Errorf("%d reset links, want 3", n)
	}
	if n := s.countOf(t, "nobody@example.com", "auth.password_reset_link"); n != 0 {
		t.Errorf("%d links to an unknown address, want none", n)
	}
}

// nativeClient has no link_base_url: no reset link could be built for it.
const nativeClient = `  - id: native
    audience: example-native
    allowed_roles: [user]
    default_roles: [user]
    first_factors: [password]
    self_registration: false
    refresh_transport: body
    origins: [https://native.example.com]
`

// TestResetClientWithoutLinkBase: a request through a client with no link_base_url is refused as
// an unknown client and leaves the account's open reset as it was: it neither replaces the link
// nor uses up the per-account limit (L-6).
func TestResetClientWithoutLinkBase(t *testing.T) {
	rds := redistest.NewServer(t)
	s := signInServer{redis: rds, regServer: startRegServerEdit(t, func(t *testing.T, cfg string) string {
		t.Helper()
		out := strings.Replace(withSecureClient(t, cfg), "\nidentifiers:", "\n"+nativeClient+"\nidentifiers:", 1)
		if !strings.Contains(out, "id: native") {
			t.Fatal("the example has no identifiers section after its clients; update the test")
		}
		return out
	}, "AUTH1_REDIS_ADDRESS="+rds.Addr(), "AUTH1_RATE_LIMITS_SEND_IP_LIMIT=100",
		"AUTH1_RATE_LIMITS_VERIFY_IP_LIMIT=100", "AUTH1_RATE_LIMITS_REGISTRATION_IP_LIMIT=100")}
	const email = "native@example.com"
	s.account(t, email)
	token, _ := s.startReset(t, email)

	s.post(t, "/v1/password-resets", fmt.Sprintf(`{"client_id":"native","value":%q}`, email)).
		want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	var open int
	if err := s.db.QueryRowContext(t.Context(), `SELECT count(*) FROM flows
		WHERE kind = 'password_reset' AND completed_at IS NULL AND cancelled_at IS NULL`).Scan(&open); err != nil {
		t.Fatal(err)
	}
	if open != 1 {
		t.Errorf("%d open resets, want the first one still open", open)
	}
	s.post(t, "/v1/password-resets/start", `{"token":"`+token+`"}`).want(t, http.StatusOK, "")
}

// TestResetOffWithoutEmail: a deployment with no identifier type of the email channel has no
// password reset (SDD D-10): serve starts, and the reset operations answer 501, without a code.
func TestResetOffWithoutEmail(t *testing.T) {
	s := startRegServerEdit(t, func(t *testing.T, cfg string) string {
		t.Helper()
		out := regexp.MustCompile(`(?m)^  email: .*\n`).ReplaceAllString(cfg, "")
		out = regexp.MustCompile(`(?m)^  phone: \{ required: false, verify: sms_otp, sign_in: false, calling_codes: \[\] \}`).
			ReplaceAllString(out, `  phone: { required: true, verify: sms_otp, sign_in: true, calling_codes: ["44"] }`)
		if strings.Contains(out, "\n  email: {") || !strings.Contains(out, `calling_codes: ["44"]`) {
			t.Fatal("the example's identifiers changed; update the test")
		}
		return out
	})
	// post checks each request and answer against the contract.
	for path, body := range map[string]string{ //nolint:gosec // made-up tokens and a test password
		"/v1/password-resets":       `{"client_id":"web","value":"+447700900123"}`,
		"/v1/password-resets/start": `{"token":"` + strings.Repeat("a", 43) + `"}`,
		"/v1/password-resets/" + fakes.ID(1).String() + "/complete": `{"token":"` + strings.Repeat("a", 43) +
			`","new_password":"correct-horse-battery-staple"}`,
	} {
		a := s.post(t, path, body)
		a.want(t, http.StatusNotImplemented, "")
		if code, ok := a.body["code"]; ok {
			t.Errorf("%s: the 501 has the code %v, want none", path, code)
		}
	}
	// The contract comes first: post would refuse to send this.
	resp, err := http.Post(s.api+"/v1/password-resets", "application/json", //nolint:noctx // a test
		strings.NewReader(`{"client_id":1}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("a request that does not bind: %d, want 422", resp.StatusCode)
	}
}

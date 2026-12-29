package main

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
)

// The code sign-in tests add clients that list otp to the sign-in server's, and make the phone a
// sign-in type. web, the example's client, lists only password.

const otpOrigin = "https://sms.example.com"

// withOTPClients adds the secure client and addOTPClients'.
func withOTPClients(t *testing.T, cfg string) string {
	t.Helper()
	return addOTPClients(t, withSecureClient(t, cfg))
}

// addOTPClients adds sms and sms-secure (codes by SMS, MFA optional and required) and mail (codes
// by email).
func addOTPClients(t *testing.T, cfg string) string {
	t.Helper()
	var clients strings.Builder
	for _, c := range []struct{ id, channel, mfa, origin string }{
		{"sms", "sms", "optional", otpOrigin}, {"sms-secure", "sms", "required", "https://sms-secure.example.com"},
		{"mail", "email", "optional", "https://mail.example.com"},
	} {
		fmt.Fprintf(&clients, `  - id: %s
    audience: example-%s
    allowed_roles: [user]
    first_factors: [password, otp]
    mfa: %s
    otp_channel: %s
    refresh_transport: cookie
    origins: [%s]
`, c.id, c.id, c.mfa, c.channel, c.origin)
	}
	out := strings.Replace(cfg, "\nidentifiers:", "\n"+clients.String()+"\nidentifiers:", 1)
	out = strings.Replace(out, "verify: sms_otp, sign_in: false", "verify: sms_otp, sign_in: true", 1)
	if !strings.Contains(out, "id: mail") || !strings.Contains(out, "verify: sms_otp, sign_in: true") {
		t.Fatal("the example's clients or phone policy changed; update the test")
	}
	return out
}

func startOTPServer(t *testing.T) signInServer {
	t.Helper()
	return signInServer{regServer: startRegServerEdit(t, withOTPClients, "AUTH1_DELIVERY_NOTICES_NEW_SIGN_IN=true",
		"AUTH1_RATE_LIMITS_REGISTRATION_IP_LIMIT=100", "AUTH1_RATE_LIMITS_SIGN_IN_IP_LIMIT=1000",
		"AUTH1_RATE_LIMITS_SEND_IP_LIMIT=1000", "AUTH1_RATE_LIMITS_VERIFY_IP_LIMIT=1000")}
}

// withPhone registers email and phone on web, verifies the phone by its SMS code and the email by
// its link, and completes the registration.
func (s signInServer) withPhone(t *testing.T, email, phone string) uuid.UUID {
	t.Helper()
	flowID, handle := s.register(t, fmt.Sprintf(`{"email":%q,"phone":%q}`, email, phone))
	s.regServer.verify(t, flowID, handle, variable(t, s.messages(t, phone, 1)[0], "code")).want(t, http.StatusOK, "")
	link := linkToken(t, s.messages(t, email, 1)[0])
	s.post(t, "/v1/verification-links/confirm", `{"token":"`+link+`"}`).want(t, http.StatusOK, "")
	s.post(t, "/v1/registrations/"+flowID+"/complete", `{"handle":"`+handle+`"}`).want(t, http.StatusOK, "")
	var id uuid.UUID
	if err := s.db.QueryRowContext(t.Context(), "SELECT account_id FROM flows WHERE id = $1", flowID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	s.exec(t, "DELETE FROM challenge_sends") // the minute between two sends to an address (L-7)
	return id
}

func (s signInServer) requestOTP(t *testing.T, client, typ, value string) answer {
	t.Helper()
	return s.post(t, "/v1/sessions/otp", fmt.Sprintf(`{"client_id":%q,"identifier":{"type":%q,"value":%q}}`, client, typ, value))
}

func (s signInServer) verifyOTP(t *testing.T, handle, code string) answer {
	t.Helper()
	return s.post(t, "/v1/sessions/otp/verify", fmt.Sprintf(`{"handle":%q,"code":%q}`, handle, code))
}

// otpCode requests a code for value on client and returns its handle and the code delivered.
func (s signInServer) otpCode(t *testing.T, client, typ, value string) (handle, code string) {
	t.Helper()
	const sent = "SELECT count(*) FROM outbox WHERE body->>'type' = 'auth.sign_in_code'"
	before := s.count(t, sent)
	a := s.requestOTP(t, client, typ, value)
	a.want(t, http.StatusAccepted, "")
	if n := s.count(t, sent); n != before+1 {
		t.Fatalf("%d sign-in codes written; want %d", n, before+1)
	}
	var challenge string
	if err := s.db.QueryRowContext(t.Context(), "SELECT id FROM challenges WHERE purpose = 'sign_in' ORDER BY id DESC LIMIT 1").Scan(&challenge); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, m := range s.messages(t, value, 1) {
			if id, _ := m["request_id"].(string); m["type"] == "auth.sign_in_code" && strings.HasPrefix(id, challenge) {
				s.exec(t, "DELETE FROM challenge_sends")
				return a.body["handle"].(string), variable(t, m, "code")
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the sign-in code was not delivered")
	return "", ""
}

func amrOf(t *testing.T, a answer) string {
	t.Helper()
	a.want(t, http.StatusOK, "")
	return fmt.Sprint(claims(t, a.body["access_token"].(string))["amr"])
}

// TestT4OTPSignIn (T-4): a client that lists only password refuses a request for a code, while a
// phone verification on that same client works; a client that lists otp signs in with a code.
func TestT4OTPSignIn(t *testing.T) {
	s := startOTPServer(t)
	const email, phone = "ada@example.org", "+447400900111"
	id := s.withPhone(t, email, phone) // verifies the phone on web

	a := s.requestOTP(t, "web", "phone", phone)
	a.want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	if fields := fmt.Sprint(a.body["errors"]); !strings.Contains(fields, "client_id") || !strings.Contains(fields, "not_allowed") {
		t.Errorf("errors %v; want client_id not_allowed", fields)
	}
	s.requestOTP(t, "sms", "email", email).want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")

	handle, code := s.otpCode(t, "sms", "phone", phone)
	a = s.verifyOTP(t, handle, code)
	if amr := amrOf(t, a); amr != "[sms]" {
		t.Errorf("amr %s", amr)
	}
	if c := claims(t, a.body["access_token"].(string)); c["sub"] != id.String() || c["aud"] != "example-sms" {
		t.Errorf("claims %v", c)
	}
	if cookies := a.header.Values("Set-Cookie"); len(cookies) != 2 || !refreshCookie.MatchString(cookies[0]) || !deviceCookie.MatchString(cookies[1]) {
		t.Errorf("Set-Cookie %q", cookies)
	}
	if !slices.ContainsFunc(s.messages(t, email, 3), func(m map[string]any) bool {
		return m["type"] == "auth.notice_new_sign_in" && variable(t, m, "client_id") == "sms"
	}) {
		t.Error("no new-sign-in notice")
	}

	handle, code = s.otpCode(t, "mail", "email", email)
	if amr := amrOf(t, s.verifyOTP(t, handle, code)); amr != "[email]" {
		t.Errorf("amr %s", amr)
	}
}

// TestOTPSignInSecondStepAPI: a code leads to the second factor of an account with TOTP, and to
// enrolment on a client that requires MFA; the first step's handle does not work there.
func TestOTPSignInSecondStepAPI(t *testing.T) {
	s := startOTPServer(t)
	const totpPhone, plainPhone = "+447400900111", "+447400900222"
	s.confirmTOTP(t, s.withPhone(t, "totp@example.org", totpPhone))
	plain := s.withPhone(t, "plain@example.org", plainPhone)

	handle, code := s.otpCode(t, "sms", "phone", totpPhone)
	s.complete(t, handle, totpFactor(totpCode(0))).want(t, http.StatusGone, "CHALLENGE_CLOSED")
	step := s.verifyOTP(t, handle, code)
	step.want(t, http.StatusAccepted, "")
	next := step.body["handle"].(string)
	if step.body["code"] != "MFA_REQUIRED" || next == handle || len(step.header.Values("Set-Cookie")) != 0 {
		t.Fatalf("step %s", step.raw)
	}
	s.verifyOTP(t, next, code).want(t, http.StatusBadRequest, "CODE_INVALID")
	if amr := amrOf(t, s.complete(t, next, totpFactor(totpCode(0)))); amr != "[sms otp mfa]" {
		t.Errorf("amr %s", amr)
	}

	handle, code = s.otpCode(t, "sms-secure", "phone", plainPhone)
	step = s.verifyOTP(t, handle, code)
	step.want(t, http.StatusAccepted, "")
	if step.body["code"] != "MFA_ENROLMENT_REQUIRED" {
		t.Fatalf("step %s", step.raw)
	}
	if amr := amrOf(t, s.enrol(t, step.body["handle"].(string), plain)); amr != "[sms otp mfa]" {
		t.Errorf("amr %s", amr)
	}
}

// shape is what an answer shows of the account: its status, headers and body, without what differs
// between any two requests.
func shape(t *testing.T, a answer) string {
	t.Helper()
	h := a.header.Clone()
	// expires_at drops the trailing zeros of its microseconds, so the length follows the clock.
	for _, k := range []string{"Date", "X-Request-Id", "Content-Length"} {
		h.Del(k)
	}
	body := map[string]any{}
	for k, v := range a.body {
		switch k {
		case "handle":
			v = len(v.(string))
		case "expires_at":
			at, err := time.Parse(time.RFC3339, v.(string))
			if err != nil {
				t.Fatal(err)
			}
			if d := time.Until(at); d < 4*time.Minute+30*time.Second || d > 5*time.Minute {
				t.Errorf("expires_at in %v; want the code's five minutes", d)
			}
			v = "in five minutes"
		case "request_id", "trace_id", "instance":
			v = "varies"
		}
		body[k] = v
	}
	return fmt.Sprintf("%d %v %v", a.status, h, body)
}

// TestOTPSignInAnswersAlike (I-20): a known and an unknown number, and a real and a made-up
// handle, are answered alike in every way the request and the verification can go.
func TestOTPSignInAnswersAlike(t *testing.T) {
	s := startOTPServer(t)
	const known, unknown = "+447400900111", "+447400900999"
	s.withPhone(t, "ada@example.org", known)
	madeUp := strings.Repeat("A", 43)

	// The union of the clients' origins admits secure's; sms does not, known number or not.
	for _, phone := range []string{known, unknown} {
		s.postFrom(t, secureOrigin, "/v1/sessions/otp", fmt.Sprintf(`{"client_id":"sms","identifier":{"type":"phone","value":%q}}`, phone)).
			want(t, http.StatusForbidden, "ORIGIN_NOT_ALLOWED")
	}

	hit, miss := s.requestOTP(t, "sms", "phone", known), s.requestOTP(t, "sms", "phone", unknown)
	hit.want(t, http.StatusAccepted, "")
	if a, b := shape(t, hit), shape(t, miss); a != b {
		t.Errorf("request: known   %s\nunknown %s", a, b)
	}
	again := s.requestOTP(t, "sms", "phone", known) // refused by L-7
	if a, b := shape(t, hit), shape(t, again); a != b {
		t.Errorf("repeated request: first %s\nsecond %s", a, b)
	}
	if n := s.count(t, "SELECT count(*) FROM outbox WHERE body->>'type' = 'auth.sign_in_code'"); n != 1 {
		t.Fatalf("%d codes sent; want 1", n)
	}
	s.exec(t, "DELETE FROM challenge_sends")

	want := s.verifyOTP(t, madeUp, "000000")
	want.want(t, http.StatusBadRequest, "CODE_INVALID")
	if _, ok := want.body["attempts_left"]; ok {
		t.Errorf("attempts_left in %s", want.raw)
	}
	same := func(what string, a answer) {
		t.Helper()
		if got, want := shape(t, a), shape(t, want); got != want {
			t.Errorf("%s: %s\nmade-up: %s", what, got, want)
		}
	}
	handle, code := s.otpCode(t, "sms", "phone", known)
	verifyFrom := func(origin, handle string) answer {
		return s.postFrom(t, origin, "/v1/sessions/otp/verify", fmt.Sprintf(`{"handle":%q,"code":%q}`, handle, code))
	}
	if a, b := shape(t, verifyFrom(secureOrigin, handle)), shape(t, verifyFrom(secureOrigin, madeUp)); a != b || !strings.HasPrefix(a, "400") {
		t.Errorf("another client's origin: real %s\nmade-up %s", a, b)
	}
	for i := range 3 {
		same(fmt.Sprintf("wrong code %d", i+1), s.verifyOTP(t, handle, wrong(code)))
	}
	same("exhausted, right code", s.verifyOTP(t, handle, code))
	s.exec(t, "UPDATE challenges SET closed_at = closed_at - interval '20 minutes', created_at = created_at - interval '30 minutes'")

	handle, code = s.otpCode(t, "sms", "phone", known)
	s.exec(t, "UPDATE challenges SET expires_at = now() - interval '1 second' WHERE closed_at IS NULL")
	same("expired", s.verifyOTP(t, handle, code))

	handle, code = s.otpCode(t, "sms", "phone", known)
	s.verifyOTP(t, handle, code).want(t, http.StatusOK, "")
	same("used", s.verifyOTP(t, handle, code))
}

// TestOTPSignInDeviceAPI: the device cookie of an earlier sign-in reaches the session, and no new
// one is set.
func TestOTPSignInDeviceAPI(t *testing.T) {
	s := startOTPServer(t)
	s.withPhone(t, "ada@example.org", "+447400900111")
	device := s.signIn(t, "web", "ada@example.org", regPassword, "").cookie(app.DeviceCookieName)
	handle, code := s.otpCode(t, "sms", "phone", "+447400900111")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.api+"/v1/sessions/otp/verify",
		strings.NewReader(fmt.Sprintf(`{"handle":%q,"code":%q}`, handle, code)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Code/1.0")
	req.Header.Set("Origin", otpOrigin)
	req.Header.Set("Cookie", app.DeviceCookieName+"="+device)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || strings.Contains(fmt.Sprint(resp.Header.Values("Set-Cookie")), app.DeviceCookieName) {
		t.Fatalf("status %d, cookies %v", resp.StatusCode, resp.Header.Values("Set-Cookie"))
	}
	if n := s.count(t, `SELECT count(*) FROM sessions a JOIN sessions b USING (device_id)
		WHERE a.client_id = 'web' AND b.client_id = 'sms' AND b.user_agent = 'Code/1.0'`); n != 1 {
		t.Errorf("%d sessions by code on the browser's device; want 1", n)
	}
}

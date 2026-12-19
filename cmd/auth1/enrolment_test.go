package main

import (
	"encoding/base32"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain/mfa"
)

// registerOn registers email on client through the API, confirms its emailed link and returns
// the flow, its handle and the account.
func (s signInServer) registerOn(t *testing.T, client, email string) (flowID, handle string, id uuid.UUID) {
	t.Helper()
	a := s.post(t, "/v1/registrations", `{"client_id":"`+client+`","display_name":"Someone","locale":"en",`+
		`"identifiers":{"email":"`+email+`"},"password":"`+regPassword+`"}`)
	a.want(t, http.StatusCreated, "")
	flowID, handle = a.body["flow_id"].(string), a.body["handle"].(string)
	link := linkToken(t, s.messages(t, email, 1)[0])
	s.post(t, "/v1/verification-links/confirm", `{"token":"`+link+`"}`).want(t, http.StatusOK, "")
	if err := s.db.QueryRowContext(t.Context(), "SELECT account_id FROM flows WHERE id = $1", flowID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return flowID, handle, id
}

// count runs a count(*) query.
func (s signInServer) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.db.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// eventData returns the data of the account's events of eventType in the outbox.
func (s signInServer) eventData(t *testing.T, id uuid.UUID, eventType string) []map[string]any {
	t.Helper()
	rows, err := s.db.QueryContext(t.Context(),
		"SELECT body FROM outbox WHERE destination = 'event' AND subject = $1 AND type = $2 ORDER BY account_version", id, eventType)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var d map[string]any
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

// codeFor is the TOTP code now for the base32 secret an enrolment start answered.
func codeFor(t *testing.T, secret string, offset int64) string {
	t.Helper()
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%06d", mfa.Code(raw, mfa.Step(time.Now())+offset, 6))
}

// wrongCodeFor is a six-digit code that is none of the steps the server could accept now.
func wrongCodeFor(t *testing.T, secret string) string {
	t.Helper()
	near := map[string]bool{}
	for o := int64(-3); o <= 3; o++ {
		near[codeFor(t, secret, o)] = true
	}
	for n := 0; ; n++ {
		if c := fmt.Sprintf("%06d", n); !near[c] {
			return c
		}
	}
}

var shownRecoveryCode = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$`)

// enrol starts and confirms enrolment on the sign_in flow under handle and returns the
// confirmation's answer; it checks that a wrong code first issues no new session.
func (s signInServer) enrol(t *testing.T, handle string, id uuid.UUID) answer {
	t.Helper()
	before := s.count(t, "SELECT count(*) FROM sessions WHERE account_id = $1", id)
	st := s.post(t, "/v1/sessions/mfa/enrolment", `{"handle":"`+handle+`"}`)
	st.want(t, http.StatusOK, "")
	secret, uri := st.body["secret"].(string), st.body["otpauth_uri"].(string)
	if st.header.Get("Cache-Control") != "no-store" || len(secret) != 32 ||
		!strings.HasPrefix(uri, "otpauth://totp/Example:") || !strings.Contains(uri, "secret="+secret+"&issuer=Example") {
		t.Fatalf("enrolment start %s, Cache-Control %q", st.raw, st.header.Get("Cache-Control"))
	}
	s.post(t, "/v1/sessions/mfa/enrolment/confirm", `{"handle":"`+handle+`","code":"`+wrongCodeFor(t, secret)+`"}`).
		want(t, http.StatusBadRequest, "CODE_INVALID")
	if n := s.count(t, "SELECT count(*) FROM sessions WHERE account_id = $1", id); n != before {
		t.Fatalf("%d sessions after a wrong code, %d before (I-16)", n, before)
	}
	a := s.post(t, "/v1/sessions/mfa/enrolment/confirm", `{"handle":"`+handle+`","code":"`+codeFor(t, secret, 0)+`"}`)
	a.want(t, http.StatusOK, "")
	return a
}

// checkEnrolled checks an enrolment confirmation's answer: tokens whose amr contains mfa, ten
// recovery codes, no-store and the refresh cookie; one session, the event and the notice.
func (s signInServer) checkEnrolled(t *testing.T, a answer, id uuid.UUID, email string) {
	t.Helper()
	c := claims(t, a.body["access_token"].(string))
	if fmt.Sprint(c["amr"]) != "[pwd otp mfa]" || c["sub"] != id.String() || c["aud"] != "example-secure" {
		t.Errorf("claims %v", c)
	}
	codes, _ := a.body["recovery_codes"].([]any)
	if len(codes) != 10 {
		t.Fatalf("%d recovery codes", len(codes))
	}
	for _, rc := range codes {
		if !shownRecoveryCode.MatchString(rc.(string)) {
			t.Errorf("recovery code %q", rc)
		}
	}
	if a.header.Get("Cache-Control") != "no-store" || !refreshCookie.MatchString(a.header.Values("Set-Cookie")[0]) {
		t.Errorf("Cache-Control %q, cookies %q", a.header.Get("Cache-Control"), a.header.Values("Set-Cookie"))
	}
	if n := s.count(t, "SELECT count(*) FROM sessions WHERE account_id = $1", id); n != 1 {
		t.Errorf("%d sessions", n)
	}
	if evs := s.eventData(t, id, "account.mfa_enrolled"); len(evs) != 1 || evs[0]["via"] != "sign_in" {
		t.Errorf("mfa_enrolled events %v", evs)
	}
	found := false
	for _, m := range s.messages(t, email, 2) {
		if m["type"] == "auth.notice_mfa_changed" {
			found = true
		}
	}
	if !found {
		t.Error("no notice_mfa_changed message")
	}
}

// TestRegistrationCompleteOptionalThroughAPI: register on the optional web client, confirm the
// link, complete: 200 with the tokens (amr ["pwd"], roles [user]), the cookies and
// account.registered.
func TestRegistrationCompleteOptionalThroughAPI(t *testing.T) {
	s := startSignInServer(t)
	flowID, handle, id := s.registerOn(t, "web", "grace@example.org")
	a := s.post(t, "/v1/registrations/"+flowID+"/complete", `{"handle":"`+handle+`"}`)
	a.want(t, http.StatusOK, "")
	c := claims(t, a.body["access_token"].(string))
	if fmt.Sprint(c["amr"]) != "[pwd]" || fmt.Sprint(c["roles"]) != "[user]" || c["sub"] != id.String() {
		t.Errorf("claims %v", c)
	}
	if cookies := a.header.Values("Set-Cookie"); len(cookies) != 2 || !refreshCookie.MatchString(cookies[0]) || !deviceCookie.MatchString(cookies[1]) {
		t.Errorf("Set-Cookie %q", cookies)
	}
	evs := s.eventData(t, id, "account.registered")
	if len(evs) != 1 || evs[0]["client_id"] != "web" || fmt.Sprint(evs[0]["roles"]) != "[user]" || evs[0]["locale"] != "en" {
		t.Errorf("registered events %v", evs)
	}
	s.post(t, "/v1/registrations/"+flowID+"/complete", `{"handle":"`+handle+`"}`).want(t, http.StatusGone, "CHALLENGE_CLOSED")
}

// TestRegistrationIncompleteThroughAPI: completing before the identifier is verified is 409.
func TestRegistrationIncompleteThroughAPI(t *testing.T) {
	s := startSignInServer(t)
	flowID, handle := s.register(t, `{"email":"grace@example.org"}`)
	s.post(t, "/v1/registrations/"+flowID+"/complete", `{"handle":"`+handle+`"}`).want(t, http.StatusConflict, "VERIFICATION_INCOMPLETE")
}

// TestRegistrationEnrolmentThroughAPI is T-30 on a registration: on the secure client (mfa:
// required) completion answers 202 MFA_ENROLMENT_REQUIRED and issues no session; enrolment gives
// the secret, a wrong code no session, and the right code the recovery codes and a session whose
// amr contains mfa.
func TestRegistrationEnrolmentThroughAPI(t *testing.T) {
	s := startSignInServer(t)
	flowID, handle, id := s.registerOn(t, "secure", "grace@example.org")
	step := s.post(t, "/v1/registrations/"+flowID+"/complete", `{"handle":"`+handle+`"}`)
	step.want(t, http.StatusAccepted, "")
	if step.body["code"] != "MFA_ENROLMENT_REQUIRED" {
		t.Fatalf("step %s", step.raw)
	}
	if n := s.count(t, "SELECT count(*) FROM sessions WHERE account_id = $1", id); n != 0 {
		t.Fatalf("%d sessions before enrolment (I-16)", n)
	}
	a := s.enrol(t, step.body["handle"].(string), id)
	s.checkEnrolled(t, a, id, "grace@example.org")
}

// TestSignInEnrolmentThroughAPI is T-30 on a sign-in: an account without TOTP signing in on the
// secure client must enrol before it gets a session; once enrolled, every client asks for the
// second factor.
func TestSignInEnrolmentThroughAPI(t *testing.T) {
	s := startSignInServer(t)
	id := s.account(t, "ada@example.org")
	before := s.count(t, "SELECT count(*) FROM sessions WHERE account_id = $1", id)
	step := s.signIn(t, "secure", "ada@example.org", regPassword, "")
	step.want(t, http.StatusAccepted, "")
	if step.body["code"] != "MFA_ENROLMENT_REQUIRED" {
		t.Fatalf("step %s", step.raw)
	}
	if n := s.count(t, "SELECT count(*) FROM sessions WHERE account_id = $1", id); n != before {
		t.Fatalf("%d sessions, %d before the sign-in (I-16)", n, before)
	}
	a := s.enrol(t, step.body["handle"].(string), id)
	c := claims(t, a.body["access_token"].(string))
	if !slices.Contains(strings.Fields(strings.Trim(fmt.Sprint(c["amr"]), "[]")), "mfa") {
		t.Errorf("amr %v", c["amr"])
	}
	if len(a.body["recovery_codes"].([]any)) != 10 {
		t.Errorf("recovery codes %v", a.body["recovery_codes"])
	}
	next := s.signIn(t, "web", "ada@example.org", regPassword, "")
	next.want(t, http.StatusAccepted, "")
	if next.body["code"] != "MFA_REQUIRED" {
		t.Errorf("next sign-in on web %s", next.raw)
	}
}


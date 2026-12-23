package main

import (
	"net/http"
	"testing"
	"time"
)

const (
	emailChangesPath = "/v1/me/email-changes"
	phoneChangesPath = "/v1/me/phone-changes"
	changedEmail     = "changed@example.net"
	changedPhone     = "+447400123456"
)

// confirmLink confirms the link of the message typ sent to "to".
func (s signInServer) confirmLink(t *testing.T, to, typ string) answer {
	t.Helper()
	return s.post(t, "/v1/verification-links/confirm", `{"token":"`+linkToken(t, s.messageOf(t, to, typ))+`"}`)
}

// webToken signs email in on the web client, whose links an email change needs, and returns the
// access token.
func (s signInServer) webToken(t *testing.T, email string) string {
	t.Helper()
	a := s.signIn(t, "web", email, regPassword, "")
	a.want(t, http.StatusOK, "")
	return a.body["access_token"].(string)
}

// startEmailChange starts a change of the token's account's email to changedEmail.
func (s signInServer) startEmailChange(t *testing.T, token string) answer {
	t.Helper()
	// The registration's link was the last message to the old address: past the minute between two (L-7).
	s.exec(t, "UPDATE challenge_sends SET sent_at = now() - interval '5 minutes'")
	a := s.me(t, token, emailChangesPath, proofJSON(regPassword, "", `"new_email":"`+changedEmail+`"`))
	a.want(t, http.StatusAccepted, "")
	return a
}

// TestT6ThroughAPI is T-6: with confirm_old_email required the email changes only after both links;
// with notify the new address's alone changes it. Either way the old address gets the notice, and
// sign-in moves to the new one.
func TestT6ThroughAPI(t *testing.T) {
	for _, mode := range []string{"required", "notify"} {
		t.Run(mode, func(t *testing.T) {
			const email = "t6@example.org"
			s := startRefreshServer(t, "AUTH1_IDENTIFIER_CHANGES_CONFIRM_OLD_EMAIL="+mode)
			id := s.account(t, email)
			tok := s.webToken(t, email)
			started := s.startEmailChange(t, tok)

			first := s.confirmLink(t, changedEmail, "auth.email_change_confirm_new")
			first.want(t, http.StatusOK, "")
			if first.body["flow_id"] != started.body["flow_id"] || first.body["complete"] != (mode == "notify") {
				t.Errorf("the new address's confirmation answered %s", first.raw)
			}
			if mode == "required" {
				s.signIn(t, "native", changedEmail, regPassword, "").want(t, http.StatusUnauthorized, "INVALID_CREDENTIALS")
				if ev := s.eventData(t, id, "account.identifier_changed"); len(ev) != 0 {
					t.Fatalf("events %v before the old address confirmed", ev)
				}
				second := s.confirmLink(t, email, "auth.email_change_confirm_old")
				second.want(t, http.StatusOK, "")
				if second.body["complete"] != true {
					t.Errorf("the old address's confirmation answered %s", second.raw)
				}
			}
			s.messageOf(t, email, "auth.notice_identifier_changed")
			s.signIn(t, "native", changedEmail, regPassword, "").want(t, http.StatusOK, "")
			s.signIn(t, "native", email, regPassword, "").want(t, http.StatusUnauthorized, "INVALID_CREDENTIALS")
			if ev := s.eventData(t, id, "account.identifier_changed"); len(ev) != 1 || ev[0]["identifier_type"] != "email" {
				t.Errorf("events %v, want one account.identifier_changed", ev)
			}
			// The session that started the change goes on.
			s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: tok}).want(t, http.StatusOK, "")
		})
	}
}

// TestIdentifierTakenThroughAPI: a value registered and verified by another account meanwhile.
func TestIdentifierTakenThroughAPI(t *testing.T) {
	const email = "taken@example.org"
	s := startRefreshServer(t, "AUTH1_IDENTIFIER_CHANGES_CONFIRM_OLD_EMAIL=notify")
	s.account(t, email)
	// The native client has no link_base_url, so its sessions cannot start an email change.
	native, _ := s.nativeTokens(t, email)
	s.me(t, native, emailChangesPath, proofJSON(regPassword, "", `"new_email":"`+changedEmail+`"`)).want(t, http.StatusUnprocessableEntity, "VALIDATION_FAILED")
	tok := s.webToken(t, email)
	s.startEmailChange(t, tok)
	token := linkToken(t, s.messageOf(t, changedEmail, "auth.email_change_confirm_new"))
	s.exec(t, "UPDATE challenge_sends SET sent_at = now() - interval '5 minutes'")
	s.account(t, changedEmail)
	s.post(t, "/v1/verification-links/confirm", `{"token":"`+token+`"}`).want(t, http.StatusConflict, "IDENTIFIER_TAKEN")
	s.signIn(t, "native", email, regPassword, "").want(t, http.StatusOK, "")
	s.me(t, tok, emailChangesPath, proofJSON(regPassword, "", `"new_email":"`+changedEmail+`"`)).want(t, http.StatusConflict, "IDENTIFIER_TAKEN")
}

// TestPhoneChangeThroughAPI: the code sent to the new number adds it, and the account's email is
// told; the configured lifetime applies.
func TestPhoneChangeThroughAPI(t *testing.T) {
	const email = "phone@example.org"
	s := startRefreshServer(t, "AUTH1_FLOWS_PHONE_CHANGE_TTL=11m")
	id := s.account(t, email)
	tok, _ := s.nativeTokens(t, email)
	st := s.me(t, tok, phoneChangesPath, proofJSON(regPassword, "", `"new_phone":"`+changedPhone+`"`))
	st.want(t, http.StatusAccepted, "")
	expires, err := time.Parse(time.RFC3339, st.body["expires_at"].(string))
	if d := time.Until(expires); err != nil || d > 11*time.Minute || d < 10*time.Minute {
		t.Errorf("expires in %v (%v), want about 11m", d, err)
	}
	path, handle := phoneChangesPath+"/"+st.body["flow_id"].(string), `{"handle":"`+st.body["handle"].(string)+`"`
	code := variable(t, s.messageOf(t, changedPhone, "auth.phone_change_code"), "code")
	s.me(t, tok, path+"/resend", handle+"}").want(t, http.StatusTooManyRequests, "RESEND_TOO_SOON")
	verify := func(code string) answer { return s.me(t, tok, path+"/verify", handle+`,"code":"`+code+`"}`) }
	verify(wrong(code)).want(t, http.StatusBadRequest, "CODE_INVALID")
	verify(code).want(t, http.StatusNoContent, "")
	verify(code).want(t, http.StatusGone, "CHALLENGE_CLOSED")
	s.messageOf(t, email, "auth.notice_identifier_changed")
	if ev := s.eventData(t, id, "account.identifier_changed"); len(ev) != 1 || ev[0]["identifier_type"] != "phone" {
		t.Errorf("events %v, want one account.identifier_changed", ev)
	}
}

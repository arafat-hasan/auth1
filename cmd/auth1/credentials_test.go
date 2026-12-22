package main

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	changePasswordPath  = "/v1/me/password"
	replaceTOTPPath     = "/v1/me/totp/replacement"
	regeneratePath      = "/v1/me/recovery-codes"
	changedPassword     = "a quite different passphrase"
	reauthRequired      = "REAUTHENTICATION_REQUIRED"
	mfaStateInvalidCode = "MFA_STATE_INVALID"
)

// proofJSON is a sensitive operation's body: the current password, the second factor if any, and
// more fields if any.
func proofJSON(pw, factor string, more ...string) string {
	b := fmt.Sprintf(`{"current_password":%q`, pw)
	if factor != "" {
		b += `,"second_factor":` + factor
	}
	for _, m := range more {
		b += "," + m
	}
	return b + "}"
}

const newPasswordField = `"new_password":"` + changedPassword + `"`

// me posts body to path with the access token.
func (s signInServer) me(t *testing.T, token, path, body string) answer {
	t.Helper()
	return s.call(t, meReq{method: http.MethodPost, path: path, token: token, body: body})
}

// TestChangePasswordThroughAPI: the change ends the other session, whose refresh and access
// tokens are refused, keeps the caller's, sends the notice and emits the event.
func TestChangePasswordThroughAPI(t *testing.T) {
	const email = "change@example.org"
	s := startRefreshServer(t)
	id := s.account(t, email)
	tok, rt := s.nativeTokens(t, email)
	other, otherRT := s.nativeTokens(t, email)

	s.me(t, tok, changePasswordPath, proofJSON("wrong", "", newPasswordField)).want(t, http.StatusForbidden, reauthRequired)
	weak := s.me(t, tok, changePasswordPath, proofJSON(regPassword, "", `"new_password":"short"`))
	weak.want(t, http.StatusUnprocessableEntity, "PASSWORD_REJECTED")
	s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: other}).want(t, http.StatusOK, "")

	s.me(t, tok, changePasswordPath, proofJSON(regPassword, "", newPasswordField)).want(t, http.StatusNoContent, "")
	s.refresh(t, refreshReq{body: `{"refresh_token":"` + otherRT + `"}`}).want(t, http.StatusUnauthorized, "SESSION_INVALID")
	wantInvalidToken(t, s.call(t, meReq{method: http.MethodGet, path: "/v1/me", token: other}))
	if list := s.mySessions(t, tok); len(list) != 1 || list[0]["current"] != true {
		t.Errorf("sessions after the change %v, want the caller's alone", list)
	}
	s.refresh(t, refreshReq{body: `{"refresh_token":"` + rt + `"}`}).want(t, http.StatusOK, "")
	s.signIn(t, "native", email, regPassword, "").want(t, http.StatusUnauthorized, "INVALID_CREDENTIALS")
	s.signIn(t, "native", email, changedPassword, "").want(t, http.StatusOK, "")

	if v, _ := s.messageOf(t, email, "auth.notice_password_changed")["variables"].(map[string]any); v["how"] != "changed" {
		t.Errorf("notice variables %v, want how changed", v)
	}
	if ev := s.eventData(t, id, "account.password_changed"); len(ev) != 1 || ev[0]["account_id"] != id.String() {
		t.Errorf("events %v, want one account.password_changed", ev)
	}
}

// TestT32SensitiveOperationsThroughAPI is T-32: with TOTP each operation needs the second factor
// besides the password, and its lack counts; without TOTP the password alone changes the
// password, and the two TOTP operations are 409.
func TestT32SensitiveOperationsThroughAPI(t *testing.T) {
	const email = "t32@example.org"
	s := startRefreshServer(t)
	id := s.account(t, email)
	tok, _ := s.nativeTokens(t, email)
	for _, path := range []string{replaceTOTPPath, regeneratePath} {
		s.me(t, tok, path, proofJSON(regPassword, "")).want(t, http.StatusConflict, mfaStateInvalidCode)
	}
	s.confirmTOTP(t, id)
	s.recoveryCodes(t, id, "ABCDE-FGHJK")
	ops := []struct{ path, more string }{{changePasswordPath, newPasswordField}, {replaceTOTPPath, ""}, {regeneratePath, ""}}
	body := func(factor, more string) string {
		if more == "" {
			return proofJSON(regPassword, factor)
		}
		return proofJSON(regPassword, factor, more)
	}
	for i, op := range ops {
		missing := s.me(t, tok, op.path, body("", op.more))
		missing.want(t, http.StatusForbidden, reauthRequired)
		wrong := s.me(t, tok, op.path, body(totpFactor(wrongTOTP()), op.more))
		wrong.want(t, http.StatusForbidden, reauthRequired)
		if missing.body["detail"] != wrong.body["detail"] || missing.body["title"] != wrong.body["title"] {
			t.Errorf("%s: a missing and a wrong factor answer differently: %s / %s", op.path, missing.raw, wrong.raw)
		}
		if n := s.count(t, "SELECT factor_failures FROM accounts WHERE id = $1", id); n != 2*(i+1) {
			t.Errorf("%s: factor_failures = %d, want %d", op.path, n, 2*(i+1))
		}
	}
	// Each code once, in rising steps within the skew (I-19). None is of the step before: were a
	// step to end before the server verifies it, it would be out of the skew.
	s.me(t, tok, replaceTOTPPath, proofJSON(regPassword, totpFactor(totpCode(0)))).want(t, http.StatusOK, "")
	s.exec(t, "UPDATE totp_factors SET last_step = NULL WHERE account_id = $1", id)
	s.me(t, tok, changePasswordPath, proofJSON(regPassword, totpFactor(totpCode(0)), newPasswordField)).want(t, http.StatusNoContent, "")
	s.me(t, tok, regeneratePath, proofJSON(changedPassword, recoveryFactor("abcde fghjk"))).want(t, http.StatusOK, "")
}

// TestReplaceTOTPThroughAPI: the old authenticator works until the confirm, the new one alone
// after it, and the recovery codes stay.
func TestReplaceTOTPThroughAPI(t *testing.T) {
	const email = "replace@example.org"
	s := startRefreshServer(t)
	id := s.account(t, email)
	tok, _ := s.nativeTokens(t, email)
	s.confirmTOTP(t, id)
	s.recoveryCodes(t, id, "ABCDE-FGHJK")

	st := s.me(t, tok, replaceTOTPPath, proofJSON(regPassword, totpFactor(totpCode(0))))
	st.want(t, http.StatusOK, "")
	s.exec(t, "UPDATE totp_factors SET last_step = NULL WHERE account_id = $1", id)
	secret, uri := st.body["secret"].(string), st.body["otpauth_uri"].(string)
	if st.header.Get("Cache-Control") != "no-store" || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("start: Cache-Control %q, URI without the secret", st.header.Get("Cache-Control"))
	}
	s.complete(t, s.mfaHandle(t, email), totpFactor(totpCode(0))).want(t, http.StatusOK, "")

	path := replaceTOTPPath + "/" + st.body["flow_id"].(string) + "/confirm"
	confirm := func(code string) answer {
		return s.me(t, tok, path, `{"handle":"`+st.body["handle"].(string)+`","code":"`+code+`"}`)
	}
	confirm(wrongCodeFor(t, secret)).want(t, http.StatusBadRequest, "CODE_INVALID")
	confirm(codeFor(t, secret, 1)).want(t, http.StatusNoContent, "")
	confirm(codeFor(t, secret, 1)).want(t, http.StatusGone, "CHALLENGE_CLOSED")
	if v, _ := s.messageOf(t, email, "auth.notice_mfa_changed")["variables"].(map[string]any); v["change"] != "replaced" {
		t.Errorf("notice variables %v, want change replaced", v)
	}

	// The steps so far are used, so clear the last one to try both authenticators now.
	s.exec(t, "UPDATE totp_factors SET last_step = NULL WHERE account_id = $1", id)
	handle := s.mfaHandle(t, email)
	s.complete(t, handle, totpFactor(totpCode(0))).want(t, http.StatusBadRequest, "CODE_INVALID")
	s.complete(t, handle, totpFactor(codeFor(t, secret, 0))).want(t, http.StatusOK, "")
	s.complete(t, s.mfaHandle(t, email), recoveryFactor("ABCDE-FGHJK")).want(t, http.StatusOK, "")
}

// TestRegenerateRecoveryCodesThroughAPI: ten new codes, not stored by any cache, replace the old.
func TestRegenerateRecoveryCodesThroughAPI(t *testing.T) {
	const email = "codes@example.org"
	s := startRefreshServer(t)
	id := s.account(t, email)
	tok, _ := s.nativeTokens(t, email)
	s.confirmTOTP(t, id)
	s.recoveryCodes(t, id, "ABCDE-FGHJK")
	a := s.me(t, tok, regeneratePath, proofJSON(regPassword, totpFactor(totpCode(0))))
	a.want(t, http.StatusOK, "")
	codes, _ := a.body["recovery_codes"].([]any)
	if len(codes) != 10 || a.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d codes, Cache-Control %q", len(codes), a.header.Get("Cache-Control"))
	}
	for _, c := range codes {
		if !shownRecoveryCode.MatchString(c.(string)) {
			t.Errorf("a code is not shown as XXXXX-XXXXX")
		}
	}
	handle := s.mfaHandle(t, email)
	s.complete(t, handle, recoveryFactor("ABCDE-FGHJK")).want(t, http.StatusBadRequest, "CODE_INVALID")
	s.complete(t, handle, recoveryFactor(codes[0].(string))).want(t, http.StatusOK, "")
}

// TestSensitiveOperationsRestricted: a suspended account's session gets ACCOUNT_RESTRICTED on all
// four operations (T-28).
func TestSensitiveOperationsRestricted(t *testing.T) {
	const email = "restricted@example.org"
	s := startRefreshServer(t)
	id := s.account(t, email)
	tok, _ := s.nativeTokens(t, email)
	s.exec(t, "UPDATE accounts SET status = 'suspended', status_reason = 'admin_action' WHERE id = $1", id)
	for path, body := range map[string]string{
		changePasswordPath: proofJSON(regPassword, "", newPasswordField),
		replaceTOTPPath:    proofJSON(regPassword, ""),
		replaceTOTPPath + "/0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7b03/confirm": `{"handle":"` + strings.Repeat("h", 43) + `","code":"123456"}`,
		regeneratePath: proofJSON(regPassword, ""),
	} {
		s.me(t, tok, path, body).want(t, http.StatusForbidden, "ACCOUNT_RESTRICTED")
	}
}

// TestChangePasswordBrowser: a browser's change needs an Origin of its own client, and its wrong
// passwords count in the bucket of its device.
func TestChangePasswordBrowser(t *testing.T) {
	const email = "browser@example.org"
	s := startRefreshServer(t)
	id := s.account(t, email)
	in := s.signIn(t, "web", email, regPassword, "")
	in.want(t, http.StatusOK, "")
	from := func(origin, body string) answer {
		return s.call(t, meReq{method: http.MethodPost, path: changePasswordPath, token: in.body["access_token"].(string), origin: origin, body: body})
	}
	from(secureOrigin, proofJSON(regPassword, "", newPasswordField)).want(t, http.StatusForbidden, "ORIGIN_NOT_ALLOWED")
	from(webOrigin, proofJSON("wrong", "", newPasswordField)).want(t, http.StatusForbidden, reauthRequired)
	if n := s.count(t, "SELECT coalesce(sum(failures), 0) FROM sign_in_throttles WHERE account_id = $1 AND bucket LIKE 'device:%'", id); n != 1 {
		t.Errorf("%d failures in a device's bucket, want 1", n)
	}
	from(webOrigin, proofJSON(regPassword, "", newPasswordField)).want(t, http.StatusNoContent, "")
}

// TestChangePasswordEndsSignInsThroughAPI: a sign-in begun with the old password can neither enrol
// an authenticator nor pass the second factor after the change.
func TestChangePasswordEndsSignInsThroughAPI(t *testing.T) {
	const email = "stale@example.org"
	s := startRefreshServer(t)
	id := s.account(t, email)
	tok, _ := s.nativeTokens(t, email)
	step := s.signIn(t, "secure", email, regPassword, "")
	step.want(t, http.StatusAccepted, "")
	s.me(t, tok, changePasswordPath, proofJSON(regPassword, "", newPasswordField)).want(t, http.StatusNoContent, "")
	s.post(t, "/v1/sessions/mfa/enrolment", `{"handle":"`+step.body["handle"].(string)+`"}`).want(t, http.StatusGone, "CHALLENGE_CLOSED")

	s.confirmTOTP(t, id)
	s.recoveryCodes(t, id, "ABCDE-FGHJK")
	step = s.signIn(t, "native", email, changedPassword, "")
	step.want(t, http.StatusAccepted, "")
	s.me(t, tok, changePasswordPath, proofJSON(changedPassword, recoveryFactor("ABCDE-FGHJK"), `"new_password":"yet another passphrase"`)).want(t, http.StatusNoContent, "")
	s.complete(t, step.body["handle"].(string), totpFactor(totpCode(0))).want(t, http.StatusGone, "CHALLENGE_CLOSED")
}

// TestReplacementLifetime: mfa.replacement_flow_ttl sets how long a replacement may be confirmed.
func TestReplacementLifetime(t *testing.T) {
	const email = "lifetime@example.org"
	s := startRefreshServer(t, "AUTH1_MFA_REPLACEMENT_FLOW_TTL=3m")
	id := s.account(t, email)
	tok, _ := s.nativeTokens(t, email)
	s.confirmTOTP(t, id)
	st := s.me(t, tok, replaceTOTPPath, proofJSON(regPassword, totpFactor(totpCode(0))))
	st.want(t, http.StatusOK, "")
	expires, err := time.Parse(time.RFC3339, st.body["expires_at"].(string))
	if d := time.Until(expires); err != nil || d > 3*time.Minute || d < 2*time.Minute {
		t.Errorf("expires in %v (%v), want about 3m", d, err)
	}
}

package main

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/google/uuid"
)

// TestSignInReplacesSessionAPI signs in again in a browser that has a refresh cookie, by each operation
// that completes a sign-in: the old session ends with the request that completes it, not before.
func TestSignInReplacesSessionAPI(t *testing.T) {
	s := startOTPServer(t)
	const (
		phone        = "+447400900333"
		email        = "ada@example.org"
		secureOrigin = "https://sms-secure.example.com"
	)
	id := s.withPhone(t, email, phone)
	browser := func(path, origin, cookie, body string) answer {
		t.Helper()
		return s.call(t, meReq{method: http.MethodPost, path: path, cookie: cookie, origin: origin, body: body})
	}
	reason := func(session string) string {
		t.Helper()
		var r string
		if err := s.db.QueryRowContext(t.Context(), "SELECT coalesce(revoke_reason, '') FROM sessions WHERE id = $1",
			uuid.MustParse(session)).Scan(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	password := func(client, origin, cookie string) answer {
		t.Helper()
		return browser("/v1/sessions", origin, cookie,
			fmt.Sprintf(`{"client_id":%q,"identifier":{"type":"email","value":%q},"password":%q}`, client, email, regPassword))
	}
	// held is the browser's session: each completed sign-in must end it and becomes the next.
	var held answer
	done := func(what string, a answer) {
		t.Helper()
		a.want(t, http.StatusOK, "")
		if old, _ := held.body["session_id"].(string); old != "" && reason(old) != "replaced" {
			t.Errorf("%s: the old session's revoke reason = %q, want replaced", what, reason(old))
		}
		held = a
	}
	waiting := func(what string) {
		t.Helper()
		if r := reason(held.body["session_id"].(string)); r != "" {
			t.Fatalf("%s: the old session was revoked before the sign-in was complete: %s", what, r)
		}
	}
	cookie := func() string { return held.cookie("__Secure-auth1_rt") }

	done("first sign-in", password("sms", otpOrigin, ""))
	done("password", password("sms", otpOrigin, cookie()))

	handle, code := s.otpCode(t, "sms", "phone", phone)
	done("code", browser("/v1/sessions/otp/verify", otpOrigin, cookie(), fmt.Sprintf(`{"handle":%q,"code":%q}`, handle, code)))

	s.confirmTOTP(t, id)
	step := password("sms", otpOrigin, cookie())
	step.want(t, http.StatusAccepted, "")
	waiting("second factor")
	done("second factor", browser("/v1/sessions/mfa", otpOrigin, cookie(),
		fmt.Sprintf(`{"handle":%q,"second_factor":%s}`, step.body["handle"], totpFactor(totpCode(0)))))

	// Forced enrolment, in a browser that holds a session from before the client required MFA.
	s.exec(t, "DELETE FROM totp_factors WHERE account_id = $1", id)
	s.exec(t, "UPDATE sessions SET client_id = 'sms-secure' WHERE id = $1", held.body["session_id"])
	step = password("sms-secure", secureOrigin, cookie())
	step.want(t, http.StatusAccepted, "")
	enrol := fmt.Sprintf(`{"handle":%q}`, step.body["handle"])
	setup := browser("/v1/sessions/mfa/enrolment", secureOrigin, cookie(), enrol)
	setup.want(t, http.StatusOK, "")
	waiting("enrolment")
	done("enrolment", browser("/v1/sessions/mfa/enrolment/confirm", secureOrigin, cookie(),
		fmt.Sprintf(`{"handle":%q,"code":%q}`, step.body["handle"], codeFor(t, setup.body["secret"].(string), 0))))
	waiting("the last session")
}

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/domain/mfa"
	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

// rfcTOTPSecret is the key confirmTOTP stores: RFC 6238 Appendix B's.
var rfcTOTPSecret = []byte("12345678901234567890")

// totpCode is the code of the step now + offset steps, as an authenticator shows it.
func totpCode(offset int64) string {
	return fmt.Sprintf("%06d", mfa.Code(rfcTOTPSecret, mfa.Step(time.Now())+offset, 6))
}

// wrongTOTP is a six-digit code that is none of the steps a server could accept now.
func wrongTOTP() string {
	near := map[string]bool{}
	for o := int64(-3); o <= 3; o++ {
		near[totpCode(o)] = true
	}
	for n := 0; ; n++ {
		if c := fmt.Sprintf("%06d", n); !near[c] {
			return c
		}
	}
}

// exampleMAC returns the MACs under the example's MAC key, as serve computes them.
func exampleMAC(t *testing.T) *crypto.MAC {
	t.Helper()
	// serve may have changed the directory; the repository is two up from this file.
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	key, err := crypto.LoadKeyFile(filepath.Join(filepath.Dir(file), "..", "..", "testdata/example/secrets/mac/mac.key"))
	if err != nil {
		t.Fatal(err)
	}
	mac, err := crypto.NewMAC(key)
	if err != nil {
		t.Fatal(err)
	}
	return mac
}

// recoveryCodes stores codes as the account's recovery codes, MACed with the example's MAC key
// as the second factor checks them.
func (s signInServer) recoveryCodes(t *testing.T, id uuid.UUID, codes ...string) {
	t.Helper()
	mac := exampleMAC(t)
	batch := uuid.Must(uuid.NewV7())
	for _, c := range codes {
		n, ok := mfa.NormaliseRecoveryCode([]byte(c))
		if !ok {
			t.Fatalf("recovery code %q", c)
		}
		s.exec(t, "INSERT INTO recovery_codes (id, account_id, code_mac, batch, created_at) VALUES ($1, $2, $3, $4, now())",
			uuid.Must(uuid.NewV7()), id, mac.RecoveryCode(id, n), batch)
	}
}

// mfaHandle signs in on the web client and returns the handle of the MFA_REQUIRED step.
func (s signInServer) mfaHandle(t *testing.T, email string) string {
	t.Helper()
	a := s.signIn(t, "web", email, regPassword, "")
	a.want(t, http.StatusAccepted, "")
	if a.body["code"] != "MFA_REQUIRED" {
		t.Fatalf("step %s", a.raw)
	}
	return a.body["handle"].(string)
}

// complete posts the second step with factor, a JSON object, and checks the exchange against the
// contract.
func (s signInServer) complete(t *testing.T, handle, factor string) answer {
	t.Helper()
	body := fmt.Sprintf(`{"handle":%q,"second_factor":%s}`, handle, factor)
	build := func(base string) *http.Request {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/v1/sessions/mfa", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "SecondStep/1.0")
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
		t.Fatalf("second step body %s: %v", raw, err)
	}
	return a
}

func totpFactor(code string) string     { return `{"totp":"` + code + `"}` }
func recoveryFactor(code string) string { return `{"recovery_code":"` + code + `"}` }

// TestCompleteSignInThroughAPI is T-31 through the API: a TOTP code signs in once in its step
// (I-19), a recovery code once (I-18), each with its amr, the second step's user agent and, for
// the recovery code, the notice of the codes left.
func TestCompleteSignInThroughAPI(t *testing.T) {
	s := startSignInServer(t)
	id := s.account(t, "ada@example.org")
	s.confirmTOTP(t, id)
	s.recoveryCodes(t, id, "ABCDE-FGH01", "ABCDE-FGH02")

	code := totpCode(0)
	a := s.complete(t, s.mfaHandle(t, "ada@example.org"), totpFactor(code))
	a.want(t, http.StatusOK, "")
	if c := claims(t, a.body["access_token"].(string)); fmt.Sprint(c["amr"]) != "[pwd otp mfa]" {
		t.Errorf("amr %v", c["amr"])
	}
	if a.header.Get("Cache-Control") != "no-store" || a.cookie("__Secure-auth1_rt") == "" {
		t.Errorf("Cache-Control %q, cookies %q", a.header.Get("Cache-Control"), a.header.Values("Set-Cookie"))
	}
	var agent string
	if err := s.db.QueryRowContext(t.Context(), "SELECT user_agent FROM sessions WHERE id = $1",
		a.body["session_id"]).Scan(&agent); err != nil {
		t.Fatal(err)
	}
	if agent != "SecondStep/1.0" {
		t.Errorf("session user agent %q", agent)
	}
	s.complete(t, s.mfaHandle(t, "ada@example.org"), totpFactor(code)).want(t, http.StatusBadRequest, "CODE_INVALID")

	r := s.complete(t, s.mfaHandle(t, "ada@example.org"), recoveryFactor("abcde fgh01"))
	r.want(t, http.StatusOK, "")
	if c := claims(t, r.body["access_token"].(string)); fmt.Sprint(c["amr"]) != "[pwd rcode mfa]" {
		t.Errorf("amr %v", c["amr"])
	}
	s.complete(t, s.mfaHandle(t, "ada@example.org"), recoveryFactor("ABCDE-FGH01")).want(t, http.StatusBadRequest, "CODE_INVALID")

	// Registration's link, two new-sign-in notices and the recovery-codes notice.
	var notice map[string]any
	for _, m := range s.messages(t, "ada@example.org", 4) {
		if m["type"] == "auth.notice_recovery_codes" {
			notice = m
		}
	}
	vars, _ := notice["variables"].(map[string]any)
	if vars["change"] != "used" || vars["remaining_codes"] != 1.0 {
		t.Errorf("recovery-codes notice %v", notice)
	}
}

// TestCompleteSignInLimitsThroughAPI: five wrong codes close the flow (L-10: 400 four times, then
// 410), and the eleventh verification after ten failures in the hour, across flows and kinds, is
// 429 with Retry-After even with the right code (T-22).
func TestCompleteSignInLimitsThroughAPI(t *testing.T) {
	s := startSignInServer(t)
	id := s.account(t, "ada@example.org")
	s.confirmTOTP(t, id)

	handle := s.mfaHandle(t, "ada@example.org")
	for left := 4; left >= 1; left-- {
		a := s.complete(t, handle, totpFactor(wrongTOTP()))
		a.want(t, http.StatusBadRequest, "CODE_INVALID")
		if a.body["attempts_left"] != float64(left) {
			t.Errorf("attempts_left %v, want %d", a.body["attempts_left"], left)
		}
	}
	s.complete(t, handle, totpFactor(wrongTOTP())).want(t, http.StatusGone, "CHALLENGE_CLOSED")
	s.complete(t, handle, totpFactor(totpCode(0))).want(t, http.StatusGone, "CHALLENGE_CLOSED")
	var reason string
	if err := s.db.QueryRowContext(t.Context(),
		"SELECT coalesce(close_reason, '') FROM flows WHERE account_id = $1 AND kind = 'sign_in' AND cancelled_at IS NOT NULL",
		id).Scan(&reason); err != nil || reason != "attempts" {
		t.Errorf("closed flow: reason %q, %v", reason, err)
	}

	// Five failures so far; four more on a second flow and one on a third, of the other kind.
	second := s.mfaHandle(t, "ada@example.org")
	for range 4 {
		s.complete(t, second, totpFactor(wrongTOTP())).want(t, http.StatusBadRequest, "CODE_INVALID")
	}
	third := s.mfaHandle(t, "ada@example.org")
	s.complete(t, third, recoveryFactor("ZZZZZ-ZZZZZ")).want(t, http.StatusBadRequest, "CODE_INVALID")
	a := s.complete(t, third, totpFactor(totpCode(0)))
	a.want(t, http.StatusTooManyRequests, "RATE_LIMITED")
	if n, err := strconv.Atoi(a.header.Get("Retry-After")); err != nil || n <= 0 || n > 3600 {
		t.Errorf("Retry-After %q", a.header.Get("Retry-After"))
	}
}

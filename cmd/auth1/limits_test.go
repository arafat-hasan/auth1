package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/testing/apitest"
	"github.com/arafat-hasan/auth1/internal/testing/assertiontest"
	"github.com/arafat-hasan/auth1/internal/testing/redistest"
)

// limitServer is serve with the thresholds of the example, the defaults of TDD-07 §2 (only L-3's first
// delay is longer, 1 m, so that a slow run does not outlast it), and a Redis of its own, the clients that sign in by code, client credentials, and loopback as a trusted proxy,
// so that a test chooses its client address.
type limitServer struct {
	signInServer
	client   *assertiontest.Client
	contract *apitest.Validator // one for every request: building it takes most of a request's time
}

func startLimitServer(t *testing.T) limitServer {
	t.Helper()
	c := assertiontest.NewClient(t, "reports", "ES256")
	keys := filepath.Join(t.TempDir(), "reports.jwks.json")
	if err := os.WriteFile(keys, c.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	rds := redistest.NewServer(t)
	s := startRegServerEdit(t, func(t *testing.T, cfg string) string {
		t.Helper()
		out := strings.Replace(addOTPClients(t, withClientCredentials(keys)(t, cfg)),
			"trusted_proxies: [] ", `trusted_proxies: ["127.0.0.0/8", "::1/128"] `, 1)
		if !strings.Contains(out, "::1/128") {
			t.Fatal("the example's trusted_proxies changed; update the test")
		}
		return out
	}, "AUTH1_REDIS_ADDRESS="+rds.Addr(), "AUTH1_RATE_LIMITS_SIGN_IN_FAILURES_FIRST_DELAY=1m")
	waitReady(t, s.api, http.StatusOK, "ok", 10*time.Second)
	return limitServer{signInServer: signInServer{regServer: s, redis: rds}, client: c, contract: apitest.New(t)}
}

// from sends a request as the client address ip and checks the exchange against the contract. body
// is JSON, or none when empty.
func (s limitServer) from(t *testing.T, ip, method, path, body string) answer {
	t.Helper()
	build := func(base string) *http.Request {
		req, err := http.NewRequestWithContext(context.Background(), method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("X-Forwarded-For", ip)
		return req
	}
	resp, err := http.DefaultClient.Do(build(s.api))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	s.contract.Check(t, build(""), resp)
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	a := answer{status: resp.StatusCode, header: resp.Header, raw: raw}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &a.body); err != nil {
			t.Fatalf("%s %s: body %s: %v", method, path, raw, err)
		}
	}
	return a
}

func (s limitServer) post(t *testing.T, ip, path, body string) answer {
	t.Helper()
	return s.from(t, ip, http.MethodPost, path, body)
}

// wantRetry checks a's status and code, and a Retry-After from 1 to most seconds.
func (a answer) wantRetry(t *testing.T, status int, code string, most int) {
	t.Helper()
	a.want(t, status, code)
	if n, err := strconv.Atoi(a.header.Get("Retry-After")); err != nil || n < 1 || n > most {
		t.Errorf("Retry-After %q; want 1 to %d", a.header.Get("Retry-After"), most)
	}
}

func registration(identifiers string) string {
	return `{"client_id":"web","display_name":"Someone","locale":"en","identifiers":` + identifiers +
		`,"password":"` + regPassword + `"}`
}

// resets counts the reset flows of the account that holds email.
func (s limitServer) resets(t *testing.T, id any) int {
	t.Helper()
	return s.count(t, "SELECT count(*) FROM flows WHERE kind = 'password_reset' AND account_id = $1", id)
}

// TestLimitsThroughAPI reaches the threshold of every limit of TDD-07 §2, at its default, and checks
// the answer the table gives. Each limit has client addresses and identifiers of its own.
func TestLimitsThroughAPI(t *testing.T) {
	s := startLimitServer(t)
	const hour = 3600

	t.Run("L-1 requests per address", func(t *testing.T) {
		const jwks = "/.well-known/jwks.json"
		for i := range 600 { // without the contract check, which under -race would outlast the minute
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.api+jwks, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Forwarded-For", "198.51.100.1")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("request %d: %d", i+1, resp.StatusCode)
			}
		}
		s.from(t, "198.51.100.1", http.MethodGet, jwks, "").wantRetry(t, http.StatusTooManyRequests, "RATE_LIMITED", 60)
		s.from(t, "198.51.100.101", http.MethodGet, jwks, "").want(t, http.StatusOK, "")
	})

	t.Run("L-2 sign-ins per address", func(t *testing.T) {
		body := func(i int) string {
			return fmt.Sprintf(`{"client_id":"web","identifier":{"type":"email","value":"nobody%d@example.org"},"password":"x"}`, i)
		}
		for i := range 30 {
			s.post(t, "198.51.100.2", "/v1/sessions", body(i)).want(t, http.StatusUnauthorized, "INVALID_CREDENTIALS")
		}
		s.post(t, "198.51.100.2", "/v1/sessions", body(30)).wantRetry(t, http.StatusTooManyRequests, "RATE_LIMITED", 300)
	})

	t.Run("L-3 failed sign-ins per account", func(t *testing.T) {
		s.account(t, "throttled@example.org")
		body := func(pw string) string {
			return `{"client_id":"web","identifier":{"type":"email","value":"throttled@example.org"},"password":"` + pw + `"}`
		}
		for range 5 {
			s.post(t, "198.51.100.3", "/v1/sessions", body("wrong password")).want(t, http.StatusUnauthorized, "INVALID_CREDENTIALS")
		}
		s.post(t, "198.51.100.103", "/v1/sessions", body(regPassword)).wantRetry(t, http.StatusTooManyRequests, "SIGN_IN_DELAYED", 60)
	})

	t.Run("L-4 registrations per address", func(t *testing.T) {
		for i := range 5 {
			s.post(t, "198.51.100.4", "/v1/registrations", registration(fmt.Sprintf(`{"email":"reg%d@example.org"}`, i))).
				want(t, http.StatusCreated, "")
		}
		s.post(t, "198.51.100.4", "/v1/registrations", registration(`{"email":"reg5@example.org"}`)).
			wantRetry(t, http.StatusTooManyRequests, "RATE_LIMITED", hour)
	})

	t.Run("L-5 resets per address, L-6 per account", func(t *testing.T) {
		id := s.account(t, "reset@example.org")
		reset := func(ip, email string) {
			t.Helper()
			s.ageSends(t) // L-7 is not what refuses here
			a := s.post(t, ip, "/v1/password-resets", `{"client_id":"web","value":"`+email+`"}`)
			if a.status != http.StatusAccepted || len(a.raw) != 0 {
				t.Fatalf("answer %d %s; want 202 with no body, always", a.status, a.raw)
			}
		}
		for i := range 10 {
			reset("198.51.100.5", fmt.Sprintf("nobody%d@example.org", i))
		}
		reset("198.51.100.5", "reset@example.org")
		if n := s.resets(t, id); n != 0 {
			t.Errorf("L-5: %d resets past the limit; want none", n)
		}
		for i, want := range []int{1, 2, 3, 3} {
			reset("198.51.100.6", "reset@example.org")
			if n := s.resets(t, id); n != want {
				t.Errorf("L-6: %d resets after request %d; want %d", n, i+1, want)
			}
		}
	})

	t.Run("L-7 sends per value", func(t *testing.T) {
		const ip = "198.51.100.7"
		a := s.post(t, ip, "/v1/registrations", registration(`{"email":"sends@example.org"}`))
		a.want(t, http.StatusCreated, "")
		resend := func() answer {
			return s.post(t, ip, "/v1/registrations/"+a.body["flow_id"].(string)+"/resend",
				`{"handle":"`+a.body["handle"].(string)+`","identifier_type":"email"}`)
		}
		resend().wantRetry(t, http.StatusTooManyRequests, "RESEND_TOO_SOON", 60)
		past := func() {
			s.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '2 minutes'")
			s.exec(t, "UPDATE challenges SET last_sent_at = last_sent_at - interval '2 minutes' WHERE last_sent_at IS NOT NULL")
		}
		for range 4 {
			past()
			resend().want(t, http.StatusAccepted, "")
		}
		past()
		resend().wantRetry(t, http.StatusTooManyRequests, "RATE_LIMITED", hour)
	})

	t.Run("L-8 sends per address", func(t *testing.T) {
		for i := range 21 {
			a := s.post(t, "198.51.100.8", "/v1/sessions/otp",
				fmt.Sprintf(`{"client_id":"sms","identifier":{"type":"phone","value":"+4474009008%02d"}}`, i))
			if i < 20 {
				a.want(t, http.StatusAccepted, "")
				continue
			}
			a.wantRetry(t, http.StatusTooManyRequests, "RATE_LIMITED", hour)
		}
	})

	t.Run("L-9 tries per code", func(t *testing.T) {
		const ip, phone = "198.51.100.9", "+447400900901"
		a := s.post(t, ip, "/v1/registrations", registration(`{"email":"tries@example.org","phone":"`+phone+`"}`))
		a.want(t, http.StatusCreated, "")
		flow, handle := "/v1/registrations/"+a.body["flow_id"].(string), a.body["handle"].(string)
		code := variable(t, s.messages(t, phone, 1)[0], "code")
		verify := func(code string) answer {
			return s.post(t, ip, flow+"/verify", `{"handle":"`+handle+`","identifier_type":"phone","code":"`+code+`"}`)
		}
		for range 2 {
			verify(wrong(code)).want(t, http.StatusBadRequest, "CODE_INVALID")
		}
		verify(wrong(code)).want(t, http.StatusGone, "CHALLENGE_CLOSED")
		verify(code).want(t, http.StatusGone, "CHALLENGE_CLOSED")
		s.ageSends(t) // past L-7: what refuses is the 15-minute pause
		s.post(t, ip, flow+"/resend", `{"handle":"`+handle+`","identifier_type":"phone"}`).
			wantRetry(t, http.StatusTooManyRequests, "RESEND_TOO_SOON", 900)
	})

	t.Run("L-10 second factors per flow, L-11 per account", func(t *testing.T) {
		const email = "factor@example.org"
		id := s.account(t, email)
		s.confirmTOTP(t, id)
		handle := s.mfaHandle(t, email)
		for range 4 {
			s.complete(t, handle, totpFactor(wrongTOTP())).want(t, http.StatusBadRequest, "CODE_INVALID")
		}
		s.complete(t, handle, totpFactor(wrongTOTP())).want(t, http.StatusGone, "CHALLENGE_CLOSED")
		s.complete(t, handle, totpFactor(totpCode(0))).want(t, http.StatusGone, "CHALLENGE_CLOSED")

		for i := range 5 { // each on a flow of its own: the account counts across flows
			s.complete(t, s.mfaHandle(t, email), totpFactor(wrongTOTP())).want(t, http.StatusBadRequest, "CODE_INVALID")
			if n := s.count(t, "SELECT factor_failures FROM accounts WHERE id = $1", id); n != 6+i {
				t.Fatalf("%d failures counted; want %d", n, 6+i)
			}
		}
		s.complete(t, s.mfaHandle(t, email), totpFactor(totpCode(0))).wantRetry(t, http.StatusTooManyRequests, "RATE_LIMITED", hour)
	})

	t.Run("L-12 verifications per address", func(t *testing.T) {
		confirm := func() answer {
			return s.post(t, "198.51.100.12", "/v1/verification-links/confirm", `{"token":"`+strings.Repeat("A", 43)+`"}`)
		}
		for range 30 {
			confirm().want(t, http.StatusGone, "CHALLENGE_CLOSED")
		}
		confirm().wantRetry(t, http.StatusTooManyRequests, "RATE_LIMITED", hour)
	})

	t.Run("L-13 SMS budget", func(t *testing.T) {
		const phone = "+447400901301"
		s.withPhone(t, "budget@example.org", phone)
		s.exec(t, `INSERT INTO sms_budget (hour, sent)
			SELECT date_trunc('hour', now(), 'UTC') + h * interval '1 hour', 100 FROM generate_series(0, 1) h
			ON CONFLICT (hour) DO UPDATE SET sent = excluded.sent`)
		s.withoutBudget(t, "198.51.100.13", phone, hour)
		s.exec(t, "DELETE FROM sms_budget")
	})

	t.Run("L-14 resumes per address", func(t *testing.T) {
		const open = "resume@example.org"
		s.post(t, "198.51.100.114", "/v1/registrations", registration(`{"email":"`+open+`"}`)).want(t, http.StatusCreated, "")
		s.ageSends(t)
		resume := func(ip, email string) {
			t.Helper()
			a := s.post(t, ip, "/v1/registrations/resume", `{"client_id":"web","identifier":{"type":"email","value":"`+email+`"}}`)
			if a.status != http.StatusAccepted {
				t.Fatalf("answer %d %s; want 202, always", a.status, a.raw)
			}
		}
		sent := func() int {
			return s.count(t, "SELECT count(*) FROM challenges WHERE purpose = 'resume' AND sends > 0")
		}
		for i := range 10 {
			resume("198.51.100.14", fmt.Sprintf("nobody%d@example.org", i))
		}
		resume("198.51.100.14", open)
		if n := sent(); n != 0 {
			t.Errorf("%d resumes sent past the limit; want none", n)
		}
		resume("198.51.100.115", open)
		if n := sent(); n != 1 {
			t.Errorf("%d resumes sent from another address; want 1", n)
		}
	})

	t.Run("L-15 tokens per client", func(t *testing.T) {
		cc := ccServer{signInServer: s.signInServer, client: s.client}
		form := func() url.Values { return assertionForm(s.client.Mint(t, tokenEndpoint, time.Now())) }
		for i := range 60 { // without the contract check, as for L-1
			resp, err := http.PostForm(s.api+"/v1/oauth/token", form())
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("token %d: %d", i+1, resp.StatusCode)
			}
		}
		a := cc.token(t, form())
		a.wantOAuth(t, http.StatusTooManyRequests, "invalid_client")
		a.wantRetry(t, http.StatusTooManyRequests, "", 60)
	})

	t.Run("SMS metrics", func(t *testing.T) {
		_, metrics := get(t, s.metrics+"/metrics")
		if n, err := strconv.ParseFloat(metricValue(metrics, "auth1_sms_sent_total"), 64); err != nil || n < 1 {
			t.Errorf("auth1_sms_sent_total = %v, %v; want the code of L-9 at least", n, err)
		}
		s.exec(t, `INSERT INTO sms_budget (hour, sent)
			SELECT date_trunc('hour', now(), 'UTC') + h * interval '1 hour', 37 FROM generate_series(0, 1) h
			ON CONFLICT (hour) DO UPDATE SET sent = excluded.sent`)
		eventually(t, 25*time.Second, func() bool { // the relay reads it every 15 s
			_, metrics := get(t, s.metrics+"/metrics")
			return metricValue(metrics, "auth1_sms_budget_remaining") == "63"
		})
	})
}

// withoutBudget checks what the spent SMS budget refuses, from ip: a code to sign in or to resume,
// the same way for known, an account's number, and one of nobody; and a registration with a phone.
// What goes by email is not refused.
func (s limitServer) withoutBudget(t *testing.T, ip, known string, most int) {
	t.Helper()
	accounts := s.count(t, "SELECT count(*) FROM accounts")
	for path, body := range map[string]string{
		"/v1/sessions/otp":         `{"client_id":"sms","identifier":{"type":"phone","value":"%s"}}`,
		"/v1/registrations/resume": `{"client_id":"web","identifier":{"type":"phone","value":"%s"}}`,
	} {
		var shapes []string
		for _, value := range []string{known, "+447400901302"} {
			a := s.post(t, ip, path, fmt.Sprintf(body, value))
			a.wantRetry(t, http.StatusServiceUnavailable, "UNAVAILABLE", most)
			a.header.Del("Retry-After") // the time to the next hour runs between the two
			delete(a.body, "retry_after")
			shapes = append(shapes, shape(t, a))
		}
		if shapes[0] != shapes[1] {
			t.Errorf("%s tells the numbers apart:\n%s\n%s", path, shapes[0], shapes[1])
		}
	}
	s.post(t, ip, "/v1/registrations", registration(`{"email":"nosms@example.org","phone":"+447400901303"}`)).
		wantRetry(t, http.StatusServiceUnavailable, "UNAVAILABLE", most)
	if n := s.count(t, "SELECT count(*) FROM accounts"); n != accounts {
		t.Errorf("%d accounts; want %d: a refused registration stores none", n, accounts)
	}
	s.post(t, ip, "/v1/registrations", registration(`{"email":"nosms@example.org"}`)).want(t, http.StatusCreated, "")
}

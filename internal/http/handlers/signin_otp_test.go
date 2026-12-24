package handlers_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/http/handlers"
	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

// otpPost serves POST /auth<path> with the device cookie dev-cookie and a user agent, and checks
// the exchange against the contract.
func otpPost(t *testing.T, s handlers.SignIn, path, body string) response {
	t.Helper()
	h := flowRouter(t, handlers.MetadataOptions{Issuer: "https://id.example.com", BasePath: "/auth"}, nil, s)
	req := httptest.NewRequest(http.MethodPost, "/auth"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Browser/1.0")
	req.Header.Set("Cookie", app.DeviceCookieName+"=dev-cookie")
	req.RemoteAddr = "192.0.2.7:4242"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()
	contract := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	contract.Header.Set("Content-Type", "application/json")
	apitest.New(t).Check(t, contract, resp)
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response{status: resp.StatusCode, header: resp.Header, body: b}
}

const (
	otpRequestBody = `{"client_id":"web","identifier":{"type":"phone","value":"+447400900111"}}`
	otpVerifyBody  = `{"handle":"hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh","code":"123456"}`
)

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	return m
}

func TestRequestSignInOtpHandler(t *testing.T) {
	t.Parallel()
	s := &fakeSignIn{started: app.OTPStarted{Handle: flow.Secret(testHandle), ExpiresAt: time.Date(2026, 12, 24, 12, 5, 0, 0, time.UTC)}}
	resp := otpPost(t, s, "/v1/sessions/otp", otpRequestBody)
	if resp.status != http.StatusAccepted || resp.header.Get("Cache-Control") != "no-store" || len(resp.header.Values("Set-Cookie")) != 0 {
		t.Errorf("status %d, headers %v", resp.status, resp.header)
	}
	if diff := cmp.Diff(map[string]any{"handle": testHandle, "expires_at": "2026-12-24T12:05:00Z"}, decode(t, resp.body)); diff != "" {
		t.Errorf("body (-want +got):\n%s", diff)
	}
	want := app.RequestSignInOTP{ClientID: "web", Type: "phone", Value: "+447400900111", IP: clientAddr}
	if diff := cmp.Diff(want, s.request, addrs); diff != "" {
		t.Errorf("command (-want +got):\n%s", diff)
	}
}

func TestVerifySignInOtpHandler(t *testing.T) {
	t.Parallel()
	s := &fakeSignIn{res: tokensResult(false, "new-device-cookie")}
	resp := otpPost(t, s, "/v1/sessions/otp/verify", otpVerifyBody)
	if resp.status != http.StatusOK || resp.header.Get("Cache-Control") != "no-store" || len(resp.header.Values("Set-Cookie")) != 2 {
		t.Errorf("status %d, headers %v; want 200 with the refresh and device cookies", resp.status, resp.header)
	}
	want := app.VerifySignInOTP{Handle: flow.Secret(testHandle), Code: flow.Secret("123456"), DeviceCookie: "dev-cookie",
		UserAgent: "Browser/1.0", IP: clientAddr}
	if diff := cmp.Diff(want, s.verify, addrs); diff != "" {
		t.Errorf("command (-want +got):\n%s", diff)
	}

	s = &fakeSignIn{res: app.SignInResult{Step: &app.SignInStep{Code: app.StepMFARequired, FlowID: testFlow,
		Handle: flow.Secret(testHandle), ExpiresAt: time.Date(2026, 12, 24, 12, 10, 0, 0, time.UTC)}}}
	resp = otpPost(t, s, "/v1/sessions/otp/verify", otpVerifyBody)
	if resp.status != http.StatusAccepted || resp.header.Get("Cache-Control") != "no-store" || len(resp.header.Values("Set-Cookie")) != 0 {
		t.Errorf("second step: status %d, headers %v", resp.status, resp.header)
	}
	wantBody := map[string]any{"code": "MFA_REQUIRED", "flow_id": testFlow.String(), "handle": testHandle, "expires_at": "2026-12-24T12:10:00Z"}
	if diff := cmp.Diff(wantBody, decode(t, resp.body)); diff != "" {
		t.Errorf("second step (-want +got):\n%s", diff)
	}
}

// TestSignInOtpHandlersUnmounted: without a sign-in both answer 501.
func TestSignInOtpHandlersUnmounted(t *testing.T) {
	t.Parallel()
	h := flowRouter(t, handlers.MetadataOptions{Issuer: "https://id.example.com"}, nil, nil)
	for path, body := range map[string]string{"/v1/sessions/otp": otpRequestBody, "/v1/sessions/otp/verify": otpVerifyBody} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotImplemented {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
}

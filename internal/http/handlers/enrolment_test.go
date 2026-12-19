package handlers_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/http/handlers"
)

type fakeEnrolment struct {
	err      error
	start    app.StartEnrolment
	confirm  app.ConfirmEnrolment
	setup    app.TOTPSetup
	enrolled app.Enrolled
}

func (f *fakeEnrolment) Start(_ context.Context, c app.StartEnrolment) (app.TOTPSetup, error) {
	f.start = c
	return f.setup, f.err
}

func (f *fakeEnrolment) Confirm(_ context.Context, c app.ConfirmEnrolment) (app.Enrolled, error) {
	f.confirm = c
	return f.enrolled, f.err
}

func enrolRouter(t *testing.T, e handlers.Enrolment) http.Handler {
	t.Helper()
	return flowRouterWith(t, defaultMetadata, nil, nil, e)
}

var (
	handleBody  = `{"handle":"` + testHandle + `"}`
	confirmBody = `{"handle":"` + testHandle + `","code":"123456"}`
)

const (
	setupURI = "otpauth://totp/Example:someone%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&algorithm=SHA1&digits=6&period=30"
)

// TestStartEnrolmentHandler answers the secret and its URI with no-store.
func TestStartEnrolmentHandler(t *testing.T) {
	t.Parallel()
	e := &fakeEnrolment{setup: app.TOTPSetup{Secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", URI: setupURI}} //nolint:gosec // RFC 6238's public test key
	resp := post(t, enrolRouter(t, e), "/v1/sessions/mfa/enrolment", handleBody)
	if resp.status != http.StatusOK || resp.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d, Cache-Control %q: %s", resp.status, resp.header.Get("Cache-Control"), resp.body)
	}
	var body map[string]string
	if err := json.Unmarshal(resp.body, &body); err != nil || body["secret"] != e.setup.Secret || body["otpauth_uri"] != setupURI {
		t.Errorf("body %s (%v)", resp.body, err)
	}
	want := app.StartEnrolment{Handle: flow.Secret(testHandle), IP: clientAddr}
	if diff := cmp.Diff(want, e.start, addrs); diff != "" {
		t.Errorf("command (-want +got):\n%s", diff)
	}
	resp = post(t, enrolRouter(t, &fakeEnrolment{err: &domain.Error{Code: domain.CodeChallengeClosed, Detail: "closed"}}),
		"/v1/sessions/mfa/enrolment", handleBody)
	if resp.status != http.StatusGone {
		t.Errorf("closed: status %d", resp.status)
	}
}

// TestConfirmEnrolmentHandler answers the tokens and the recovery codes with the cookies and
// no-store; for a native client the refresh token is in the body.
func TestConfirmEnrolmentHandler(t *testing.T) {
	t.Parallel()
	codes := []string{"ABCDE-FGH01", "ABCDE-FGH02"}
	for _, native := range []bool{false, true} {
		device := "new-device-cookie"
		if native {
			device = ""
		}
		e := &fakeEnrolment{enrolled: app.Enrolled{SignedIn: *tokensResult(native, device).Tokens, RecoveryCodes: codes}}
		resp := post(t, enrolRouter(t, e), "/v1/sessions/mfa/enrolment/confirm", confirmBody)
		if resp.status != http.StatusOK || resp.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("native %t: status %d, Cache-Control %q: %s", native, resp.status, resp.header.Get("Cache-Control"), resp.body)
		}
		var body map[string]any
		if err := json.Unmarshal(resp.body, &body); err != nil {
			t.Fatal(err)
		}
		got, _ := body["recovery_codes"].([]any)
		if body["access_token"] != "header.claims.signature" || len(got) != 2 || got[0] != codes[0] {
			t.Errorf("native %t: body %s", native, resp.body)
		}
		cookies := resp.header.Values("Set-Cookie")
		switch {
		case native && (len(cookies) != 0 || body["refresh_token"] != "refresh-token-value"):
			t.Errorf("native: cookies %q, body %s", cookies, resp.body)
		case !native && (len(cookies) != 2 || !strings.HasPrefix(cookies[0], "__Secure-auth1_rt=refresh-token-value;") || body["refresh_token"] != nil):
			t.Errorf("browser: cookies %q, body %s", cookies, resp.body)
		}
		want := app.ConfirmEnrolment{Handle: flow.Secret(testHandle), Code: flow.Secret("123456"), IP: clientAddr}
		if diff := cmp.Diff(want, e.confirm, addrs); diff != "" {
			t.Errorf("command (-want +got):\n%s", diff)
		}
	}
}

// TestConfirmEnrolmentHandlerRefusals: the use case's refusals are problem details.
func TestConfirmEnrolmentHandlerRefusals(t *testing.T) {
	t.Parallel()
	left := 4
	for _, tc := range []struct {
		err    error
		status int
	}{
		{&domain.Error{Code: domain.CodeCodeInvalid, Detail: "the code is wrong", AttemptsLeft: &left}, http.StatusBadRequest},
		{&domain.Error{Code: domain.CodeChallengeClosed, Detail: "closed"}, http.StatusGone},
		{&domain.Error{Code: domain.CodeRateLimited, Detail: "later", RetryAfter: time.Hour}, http.StatusTooManyRequests},
	} {
		resp := post(t, enrolRouter(t, &fakeEnrolment{err: tc.err}), "/v1/sessions/mfa/enrolment/confirm", confirmBody)
		if resp.status != tc.status {
			t.Errorf("%v: status %d, want %d", tc.err, resp.status, tc.status)
		}
	}
}

// TestEnrolmentHandlersNotImplemented: without an enrolment both operations answer 501.
func TestEnrolmentHandlersNotImplemented(t *testing.T) {
	t.Parallel()
	h := flowRouter(t, defaultMetadata, nil, nil)
	for path, body := range map[string]string{"/v1/sessions/mfa/enrolment": handleBody, "/v1/sessions/mfa/enrolment/confirm": confirmBody} {
		if resp := postUnchecked(t, h, path, body); resp.status != http.StatusNotImplemented {
			t.Errorf("%s: status %d, want 501", path, resp.status)
		}
	}
}

// TestCompleteRegistrationHandler answers the tokens with their cookies, or the enrolment step;
// refusals are problem details.
func TestCompleteRegistrationHandler(t *testing.T) {
	t.Parallel()
	path := "/v1/registrations/" + testFlow.String() + "/complete"
	reg := &fakeRegistration{signedIn: tokensResult(false, "new-device-cookie")}
	resp := post(t, regRouter(t, reg), path, handleBody)
	if resp.status != http.StatusOK || len(resp.header.Values("Set-Cookie")) != 2 || resp.header.Get("Cache-Control") != "no-store" {
		t.Errorf("tokens: status %d, header %v: %s", resp.status, resp.header, resp.body)
	}
	want := app.CompleteRegistration{FlowID: testFlow, Handle: flow.Secret(testHandle), IP: clientAddr}
	if diff := cmp.Diff(want, reg.complete, addrs); diff != "" {
		t.Errorf("command (-want +got):\n%s", diff)
	}

	expires := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	reg = &fakeRegistration{signedIn: app.SignInResult{Step: &app.SignInStep{Code: app.StepMFAEnrolmentRequired,
		FlowID: testFlow, Handle: flow.Secret(testHandle), ExpiresAt: expires}}}
	resp = post(t, regRouter(t, reg), path, handleBody)
	var step map[string]any
	if err := json.Unmarshal(resp.body, &step); err != nil || resp.status != http.StatusAccepted ||
		step["code"] != "MFA_ENROLMENT_REQUIRED" || step["handle"] != testHandle || resp.header.Get("Cache-Control") != "no-store" {
		t.Errorf("step: status %d: %s (%v)", resp.status, resp.body, err)
	}

	for _, tc := range []struct {
		err    error
		status int
	}{
		{&domain.Error{Code: domain.CodeVerificationIncomplete, Detail: "not yet"}, http.StatusConflict},
		{&domain.Error{Code: domain.CodeChallengeClosed, Detail: "closed"}, http.StatusGone},
	} {
		if resp := post(t, regRouter(t, &fakeRegistration{err: tc.err}), path, handleBody); resp.status != tc.status {
			t.Errorf("%v: status %d, want %d", tc.err, resp.status, tc.status)
		}
	}
	if resp := postUnchecked(t, flowRouter(t, defaultMetadata, nil, nil), path, handleBody); resp.status != http.StatusNotImplemented {
		t.Errorf("no registration: status %d, want 501", resp.status)
	}
}

// postUnchecked serves POST path with body without checking the exchange: for answers the
// contract does not list, such as 501.
func postUnchecked(t *testing.T, h http.Handler, path, body string) response {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return response{status: rec.Code, header: rec.Header(), body: rec.Body.Bytes()}
}

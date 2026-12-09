package handlers_test

import (
	"context"
	"encoding/json"
	"io"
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
	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

func (f *fakeSignIn) SecondFactor(_ context.Context, c app.SignInSecondFactor) (app.SignedIn, error) {
	f.second = c
	f.secondCalls++
	if f.err != nil {
		return app.SignedIn{}, f.err
	}
	return *f.res.Tokens, nil
}

// completePost serves POST /auth/v1/sessions/mfa with body and the user agent, and checks the
// exchange against the contract.
func completePost(t *testing.T, s handlers.SignIn, body string) response {
	t.Helper()
	h := flowRouter(t, handlers.MetadataOptions{Issuer: "https://id.example.com", BasePath: "/auth"}, nil, s)
	req := httptest.NewRequest(http.MethodPost, "/auth/v1/sessions/mfa", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Browser/2.0")
	req.RemoteAddr = "192.0.2.7:4242"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()
	contract := httptest.NewRequest(http.MethodPost, "/v1/sessions/mfa", strings.NewReader(body))
	contract.Header.Set("Content-Type", "application/json")
	apitest.New(t).Check(t, contract, resp)
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response{status: resp.StatusCode, header: resp.Header, body: b}
}

func completeBody(factor string) string {
	return `{"handle":"` + testHandle + `","second_factor":` + factor + `}`
}

// TestCompleteSignInHandler maps each kind of second factor and the user agent into the command,
// and answers the tokens with their cookies and no-store.
func TestCompleteSignInHandler(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		factor string
		want   app.SecondFactorValue
	}{
		{`{"totp":"123456"}`, app.SecondFactorValue{TOTP: flow.Secret("123456")}},
		{`{"recovery_code":"abcde-fghjk"}`, app.SecondFactorValue{RecoveryCode: flow.Secret("abcde-fghjk")}},
	} {
		s := &fakeSignIn{res: tokensResult(false, "new-device-cookie")}
		resp := completePost(t, s, completeBody(tc.factor))
		if resp.status != http.StatusOK {
			t.Fatalf("%s: status %d: %s", tc.factor, resp.status, resp.body)
		}
		if got := resp.header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control %q", got)
		}
		if n := len(resp.header.Values("Set-Cookie")); n != 2 {
			t.Errorf("%d cookies, want the refresh and device cookies", n)
		}
		var body map[string]any
		if err := json.Unmarshal(resp.body, &body); err != nil || body["access_token"] != "header.claims.signature" {
			t.Errorf("body %s (%v)", resp.body, err)
		}
		want := app.SignInSecondFactor{Handle: flow.Secret(testHandle), Value: tc.want, UserAgent: "Browser/2.0", IP: clientAddr}
		if diff := cmp.Diff(want, s.second, addrs); diff != "" {
			t.Errorf("%s command (-want +got):\n%s", tc.factor, diff)
		}
	}
}

// TestCompleteSignInHandlerRefusals: a second factor outside the contract is 422 before the use
// case; the use case's refusals are problem details.
func TestCompleteSignInHandlerRefusals(t *testing.T) {
	t.Parallel()
	for _, factor := range []string{
		`{}`, `{"totp":"123456","recovery_code":"ABCDE-FGHJK"}`, `{"totp":"12345"}`, `{"totp":"12345a"}`,
		`{"recovery_code":"ABCDE"}`, `{"recovery_code":"ABCDE-FGHJK-LMNPQ"}`, `{"other":"x"}`, `"123456"`,
	} {
		// The contract refuses these requests, so the exchange is not checked against it.
		s := &fakeSignIn{res: tokensResult(false, "")}
		h := flowRouter(t, defaultMetadata, nil, s)
		req := httptest.NewRequest(http.MethodPost, "/v1/sessions/mfa", strings.NewReader(completeBody(factor)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnprocessableEntity || s.secondCalls != 0 ||
			!strings.Contains(rec.Body.String(), `"VALIDATION_FAILED"`) {
			t.Errorf("%s: status %d, calls %d: %s; want 422 and no call", factor, rec.Code, s.secondCalls, rec.Body)
		}
	}
	left := 3
	for _, tc := range []struct {
		err    error
		status int
	}{
		{&domain.Error{Code: domain.CodeCodeInvalid, Detail: "the code is wrong", AttemptsLeft: &left}, http.StatusBadRequest},
		{&domain.Error{Code: domain.CodeChallengeClosed, Detail: "the challenge is closed"}, http.StatusGone},
		{&domain.Error{Code: domain.CodeRateLimited, Detail: "later", RetryAfter: time.Hour}, http.StatusTooManyRequests},
	} {
		resp := completePost(t, &fakeSignIn{err: tc.err}, completeBody(`{"totp":"123456"}`))
		if resp.status != tc.status {
			t.Errorf("%v: status %d, want %d", tc.err, resp.status, tc.status)
		}
	}
}

func TestCompleteSignInHandlerNotImplemented(t *testing.T) {
	t.Parallel()
	h := flowRouter(t, defaultMetadata, nil, nil)
	req := httptest.NewRequest(http.MethodPost, "/v1/sessions/mfa", strings.NewReader(completeBody(`{"totp":"123456"}`)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotImplemented {
		t.Errorf("status %d, want 501 without a sign-in", rec.Code)
	}
}

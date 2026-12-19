package handlers_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/http/handlers"
)

// fakeRecovery records the commands it gets and answers with err, or with started.
type fakeRecovery struct {
	err      error
	request  app.RequestReset
	start    app.StartReset
	complete app.CompleteReset
	calls    int
	started  app.ResetStarted
}

func (f *fakeRecovery) Request(_ context.Context, c app.RequestReset) error {
	f.request = c
	f.calls++
	return f.err
}

func (f *fakeRecovery) Start(_ context.Context, c app.StartReset) (app.ResetStarted, error) {
	f.start = c
	f.calls++
	return f.started, f.err
}

func (f *fakeRecovery) Complete(_ context.Context, c app.CompleteReset) error {
	f.complete = c
	f.calls++
	return f.err
}

// recoveryRouter is the router serving the API with rec as the recovery (nil: none).
func recoveryRouter(t *testing.T, rec handlers.Recovery) http.Handler {
	t.Helper()
	return flowRouter(t, defaultMetadata, nil, nil, func(a *handlers.API) { a.WithRecovery(rec) })
}

var resetToken = strings.Repeat("t", 43)

func completePath() string { return "/v1/password-resets/" + testFlow.String() + "/complete" }

func TestRequestPasswordResetHandler(t *testing.T) {
	t.Parallel()
	rec := &fakeRecovery{}
	resp := post(t, recoveryRouter(t, rec), "/v1/password-resets", `{"client_id":"web","value":"someone@example.com"}`)
	if resp.status != http.StatusAccepted || len(resp.body) != 0 {
		t.Fatalf("status %d, body %q; want 202 and no body", resp.status, resp.body)
	}
	want := app.RequestReset{ClientID: "web", Value: "someone@example.com", IP: clientAddr}
	if diff := cmp.Diff(want, rec.request, addrs); diff != "" {
		t.Errorf("command (-want +got):\n%s", diff)
	}
}

func TestStartPasswordResetHandler(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		started app.ResetStarted
		want    string
	}{
		{app.ResetStarted{FlowID: testFlow, Proof: flow.ProofTOTP}, `{"flow_id":"` + testFlow.String() + `","proof":"totp"}`},
		{app.ResetStarted{FlowID: testFlow, Proof: flow.ProofSMS, MaskedPhone: "••••••••0100"},
			`{"flow_id":"` + testFlow.String() + `","proof":"sms","masked_phone":"••••••••0100"}`},
		{app.ResetStarted{FlowID: testFlow, Proof: flow.ProofNone}, `{"flow_id":"` + testFlow.String() + `","proof":"none"}`},
	} {
		rec := &fakeRecovery{started: tc.started}
		resp := post(t, recoveryRouter(t, rec), "/v1/password-resets/start", `{"token":"`+resetToken+`"}`)
		if resp.status != http.StatusOK {
			t.Fatalf("status %d: %s", resp.status, resp.body)
		}
		var got, want map[string]any
		if err := json.Unmarshal(resp.body, &got); err != nil {
			t.Fatal(err)
		}
		_ = json.Unmarshal([]byte(tc.want), &want)
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s: body (-want +got):\n%s", tc.started.Proof, diff)
		}
		if string(rec.start.Token) != resetToken || rec.start.IP != clientAddr {
			t.Errorf("command = %+v", rec.start)
		}
	}
}

func TestCompletePasswordResetHandler(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		extra string
		want  app.CompleteReset
	}{
		{``, app.CompleteReset{}},
		{`,"second_factor":{"totp":"123456"}`, app.CompleteReset{Factor: app.SecondFactorValue{TOTP: flow.Secret("123456")}}},
		{`,"second_factor":{"recovery_code":"ABCDE-FGHJK"}`,
			app.CompleteReset{Factor: app.SecondFactorValue{RecoveryCode: flow.Secret("ABCDE-FGHJK")}}},
		{`,"code":"654321"`, app.CompleteReset{Code: flow.Secret("654321")}},
	} {
		rec := &fakeRecovery{}
		body := `{"token":"` + resetToken + `","new_password":"a brand new passphrase"` + tc.extra + `}`
		resp := post(t, recoveryRouter(t, rec), completePath(), body)
		if resp.status != http.StatusNoContent {
			t.Fatalf("%s: status %d: %s", tc.extra, resp.status, resp.body)
		}
		want := tc.want
		want.FlowID, want.Token, want.NewPassword, want.IP = testFlow, flow.Secret(resetToken), flow.Secret("a brand new passphrase"), clientAddr
		if diff := cmp.Diff(want, rec.complete, addrs); diff != "" {
			t.Errorf("%s: command (-want +got):\n%s", tc.extra, diff)
		}
	}
}

// TestCompletePasswordResetHandlerRefusals checks that a second factor outside the contract's
// oneOf is 422 before the use case is called.
func TestCompletePasswordResetHandlerRefusals(t *testing.T) {
	t.Parallel()
	for _, factor := range []string{`{}`, `{"totp":"123456","recovery_code":"ABCDE-FGHJK"}`, `{"totp":"12345"}`, `{"other":"x"}`} {
		rec := &fakeRecovery{}
		h := recoveryRouter(t, rec)
		body := `{"token":"` + resetToken + `","new_password":"a brand new passphrase","second_factor":` + factor + `}`
		req := httptest.NewRequest(http.MethodPost, completePath(), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusUnprocessableEntity || rec.calls != 0 {
			t.Errorf("%s: status %d, calls %d; want 422 and no call", factor, w.Code, rec.calls)
		}
	}
}

// TestRecoveryErrors answers each code the three operations may give (TDD-02 §10) and checks
// every answer against the contract.
func TestRecoveryErrors(t *testing.T) {
	t.Parallel()
	left := 2
	errs := []struct {
		err    error
		status int
	}{
		{&domain.Error{Code: domain.CodeValidationFailed, Detail: "x",
			Fields: []domain.FieldError{{Field: "client_id", Code: domain.FieldUnknown}}}, 422},
		{&domain.Error{Code: domain.CodePasswordRejected, Detail: "x", Reasons: []string{"too_short"}}, 422},
		{&domain.Error{Code: domain.CodeRateLimited, Detail: "x", RetryAfter: time.Hour}, 429},
		{&domain.Error{Code: domain.CodeResendTooSoon, Detail: "x", RetryAfter: time.Minute}, 429},
		{&domain.Error{Code: domain.CodeCodeInvalid, Detail: "x", AttemptsLeft: &left}, 400},
		{&domain.Error{Code: domain.CodeChallengeClosed, Detail: "x"}, 410},
	}
	ops := []struct {
		path, body string
		codes      []domain.Code
	}{
		{"/v1/password-resets", `{"client_id":"web","value":"someone@example.com"}`,
			[]domain.Code{domain.CodeValidationFailed, domain.CodeRateLimited}},
		{"/v1/password-resets/start", `{"token":"` + resetToken + `"}`,
			[]domain.Code{domain.CodeChallengeClosed, domain.CodeRateLimited, domain.CodeResendTooSoon}},
		{completePath(), `{"token":"` + resetToken + `","new_password":"a brand new passphrase"}`,
			[]domain.Code{domain.CodeValidationFailed, domain.CodePasswordRejected, domain.CodeCodeInvalid,
				domain.CodeChallengeClosed, domain.CodeRateLimited}},
	}
	for _, op := range ops {
		for _, e := range errs {
			var de *domain.Error
			if !errors.As(e.err, &de) || !slices.Contains(op.codes, de.Code) {
				continue
			}
			t.Run(op.path+" "+string(de.Code), func(t *testing.T) {
				t.Parallel()
				resp := post(t, recoveryRouter(t, &fakeRecovery{err: e.err}), op.path, op.body)
				if resp.status != e.status || !strings.Contains(string(resp.body), `"code":"`+string(de.Code)+`"`) {
					t.Errorf("status %d, body %s; want %d %s", resp.status, resp.body, e.status, de.Code)
				}
			})
		}
	}
}

func TestRecoveryNotImplemented(t *testing.T) {
	t.Parallel()
	for _, op := range []struct{ path, body string }{
		{"/v1/password-resets", `{"client_id":"web","value":"someone@example.com"}`},
		{"/v1/password-resets/start", `{"token":"` + resetToken + `"}`},
		{completePath(), `{"token":"` + resetToken + `","new_password":"a brand new passphrase"}`},
	} {
		// 501 is outside the contract, so the exchange is not checked against it.
		req := httptest.NewRequest(http.MethodPost, op.path, strings.NewReader(op.body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		recoveryRouter(t, nil).ServeHTTP(w, req)
		if w.Code != http.StatusNotImplemented {
			t.Errorf("%s: status %d, want 501", op.path, w.Code)
		}
	}
}

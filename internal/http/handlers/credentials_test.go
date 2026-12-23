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
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/http/handlers"
)

// fakeCredentials records what the handlers pass to app.PasswordChange and app.MyTOTP.
type fakeCredentials struct {
	cur     app.CurrentSession
	change  *app.ChangePassword
	proof   *app.ReauthProof
	meta    app.RequestMeta
	confirm *app.ConfirmReplacement
	enable  *app.ConfirmTOTP
	removed bool
	err     error
}

func (f *fakeCredentials) Change(_ context.Context, cur app.CurrentSession, cmd app.ChangePassword) error {
	f.cur, f.change = cur, &cmd
	return f.err
}

var replacementFlow = uuid.MustParse("0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7b03")

func (f *fakeCredentials) StartReplacement(_ context.Context, cur app.CurrentSession, p app.ReauthProof, m app.RequestMeta) (app.TOTPReplacement, error) {
	f.cur, f.proof, f.meta = cur, &p, m
	return app.TOTPReplacement{FlowID: replacementFlow, Handle: flow.Secret(strings.Repeat("h", 43)),
		Setup:     app.TOTPSetup{Secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", URI: "otpauth://totp/Example:a?secret=x"}, //nolint:gosec // a made-up secret
		ExpiresAt: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)}, f.err
}

func (f *fakeCredentials) ConfirmReplacement(_ context.Context, cur app.CurrentSession, cmd app.ConfirmReplacement) error {
	f.cur, f.confirm = cur, &cmd
	return f.err
}

func (f *fakeCredentials) RegenerateRecoveryCodes(_ context.Context, cur app.CurrentSession, p app.ReauthProof, m app.RequestMeta) (app.RecoveryCodes, error) {
	f.cur, f.proof, f.meta = cur, &p, m
	return app.RecoveryCodes{"AAAAA-BBBBB", "CCCCC-DDDDD"}, f.err
}

func (f *fakeCredentials) Enable(_ context.Context, cur app.CurrentSession, p app.ReauthProof, m app.RequestMeta) (app.TOTPSetup, error) {
	f.cur, f.proof, f.meta = cur, &p, m
	return app.TOTPSetup{Secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", URI: "otpauth://totp/Example:a?secret=x"}, f.err //nolint:gosec // a made-up secret
}

func (f *fakeCredentials) ConfirmEnable(_ context.Context, cur app.CurrentSession, cmd app.ConfirmTOTP) (app.RecoveryCodes, error) {
	f.cur, f.enable = cur, &cmd
	return app.RecoveryCodes{"AAAAA-BBBBB", "CCCCC-DDDDD"}, f.err
}

func (f *fakeCredentials) Remove(_ context.Context, cur app.CurrentSession, p app.ReauthProof, m app.RequestMeta) error {
	f.cur, f.proof, f.meta, f.removed = cur, &p, m, true
	return f.err
}

func mountCredentials(f *fakeCredentials) func(*handlers.API) {
	return func(a *handlers.API) {
		a.WithPasswordChange(f)
		a.WithMyTOTP(f)
	}
}

const (
	changePath      = "/v1/me/password"
	replacePath     = "/v1/me/totp/replacement"
	regeneratePath  = "/v1/me/recovery-codes"
	totpPath        = "/v1/me/totp"
	totpConfirmPath = "/v1/me/totp/confirm"
	changeBody      = `{"current_password":"the old passphrase","new_password":"the new passphrase","second_factor":{"totp":"123456"}}`
	proofBody       = `{"current_password":"the old passphrase","second_factor":{"recovery_code":"AAAAA-BBBBB"}}`
)

var replaceConfirmPath, replaceConfirmBody = replacePath + "/" + replacementFlow.String() + "/confirm",
	`{"handle":"` + strings.Repeat("h", 43) + `","code":"123456"}`

// credentialOps are the operations with a valid body each.
var credentialOps = map[string][3]string{
	"changePassword":          {http.MethodPost, changePath, changeBody},
	"startTotpReplacement":    {http.MethodPost, replacePath, proofBody},
	"confirmTotpReplacement":  {http.MethodPost, replaceConfirmPath, replaceConfirmBody},
	"regenerateRecoveryCodes": {http.MethodPost, regeneratePath, proofBody},
	"startTotpEnrolment":      {http.MethodPost, totpPath, proofBody},
	"confirmTotpEnrolment":    {http.MethodPost, totpConfirmPath, `{"code":"123456"}`},
	"removeTotp":              {http.MethodDelete, totpPath, proofBody},
}

func TestStartTotpEnrolmentHandler(t *testing.T) {
	t.Parallel()
	f := &fakeCredentials{}
	status, header, body := meCall(t, meRig(t, &mePrinc, mountCredentials(f)), http.MethodPost, totpPath, `{"current_password":"the old passphrase"}`)
	want := map[string]any{"secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "otpauth_uri": "otpauth://totp/Example:a?secret=x"} //nolint:gosec // as above
	if diff := cmp.Diff(want, body); status != http.StatusOK || diff != "" || header.Get("Cache-Control") != "no-store" {
		t.Errorf("status %d, Cache-Control %q, body (-want +got):\n%s", status, header.Get("Cache-Control"), diff)
	}
	if f.proof.SecondFactor != nil || string(f.proof.CurrentPassword) != "the old passphrase" {
		t.Error("the proof is not the request's")
	}
}

func TestConfirmTotpEnrolmentHandler(t *testing.T) {
	t.Parallel()
	f := &fakeCredentials{}
	status, header, body := meCall(t, meRig(t, &mePrinc, mountCredentials(f)), http.MethodPost, totpConfirmPath, `{"code":"123456"}`)
	want := map[string]any{"recovery_codes": []any{"AAAAA-BBBBB", "CCCCC-DDDDD"}}
	if diff := cmp.Diff(want, body); status != http.StatusOK || diff != "" || header.Get("Cache-Control") != "no-store" {
		t.Errorf("status %d, Cache-Control %q, body (-want +got):\n%s", status, header.Get("Cache-Control"), diff)
	}
	if string(f.enable.Code) != "123456" {
		t.Error("the command does not hold the request's code")
	}
}

func TestRemoveTotpHandler(t *testing.T) {
	t.Parallel()
	f := &fakeCredentials{}
	status, _, body := meCall(t, meRig(t, &mePrinc, mountCredentials(f)), http.MethodDelete, totpPath, proofBody)
	if status != http.StatusNoContent || !f.removed {
		t.Fatalf("status %d: %v", status, body)
	}
	if f.proof.SecondFactor == nil || string(f.proof.SecondFactor.RecoveryCode) != "AAAAA-BBBBB" {
		t.Error("the proof is not the request's")
	}
}

func TestChangePasswordHandler(t *testing.T) {
	t.Parallel()
	f := &fakeCredentials{}
	status, _, body := meCall(t, meRig(t, &mePrinc, mountCredentials(f)), http.MethodPost, changePath, changeBody, "Origin: https://web.example.com")
	if status != http.StatusNoContent {
		t.Fatalf("status %d: %v", status, body)
	}
	c := f.change
	if string(c.Proof.CurrentPassword) != "the old passphrase" || string(c.NewPassword) != "the new passphrase" ||
		c.Proof.SecondFactor == nil || string(c.Proof.SecondFactor.TOTP) != "123456" {
		t.Error("the command does not hold the request's values")
	}
	if c.Meta.Origin != "https://web.example.com" || !c.Meta.IP.IsValid() || f.cur.SessionID != meSession {
		t.Errorf("meta %+v, session %s", c.Meta, f.cur.SessionID)
	}
}

func TestStartTotpReplacementHandler(t *testing.T) {
	t.Parallel()
	f := &fakeCredentials{}
	h := meRig(t, &mePrinc, mountCredentials(f))
	status, header, body := meCall(t, h, http.MethodPost, replacePath, `{"current_password":"the old passphrase"}`)
	want := map[string]any{"flow_id": replacementFlow.String(), "handle": strings.Repeat("h", 43), "expires_at": "2026-12-22T09:00:00Z", //nolint:gosec // as above
		"secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "otpauth_uri": "otpauth://totp/Example:a?secret=x"}
	if diff := cmp.Diff(want, body); status != http.StatusOK || diff != "" {
		t.Errorf("status %d, body (-want +got):\n%s", status, diff)
	}
	if got := header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}
	if f.proof.SecondFactor != nil || string(f.proof.CurrentPassword) != "the old passphrase" {
		t.Error("the proof is not the request's")
	}
}

func TestConfirmTotpReplacementHandler(t *testing.T) {
	t.Parallel()
	f := &fakeCredentials{}
	status, _, body := meCall(t, meRig(t, &mePrinc, mountCredentials(f)), http.MethodPost, replaceConfirmPath, replaceConfirmBody)
	if status != http.StatusNoContent {
		t.Fatalf("status %d: %v", status, body)
	}
	if c := f.confirm; c.FlowID != replacementFlow || string(c.Handle) != strings.Repeat("h", 43) || string(c.Code) != "123456" {
		t.Error("the command does not hold the request's values")
	}
}

func TestRegenerateRecoveryCodesHandler(t *testing.T) {
	t.Parallel()
	f := &fakeCredentials{}
	status, header, body := meCall(t, meRig(t, &mePrinc, mountCredentials(f)), http.MethodPost, regeneratePath, proofBody)
	want := map[string]any{"recovery_codes": []any{"AAAAA-BBBBB", "CCCCC-DDDDD"}}
	if diff := cmp.Diff(want, body); status != http.StatusOK || diff != "" || header.Get("Cache-Control") != "no-store" {
		t.Errorf("status %d, Cache-Control %q, body (-want +got):\n%s", status, header.Get("Cache-Control"), diff)
	}
	if f.proof.SecondFactor == nil || string(f.proof.SecondFactor.RecoveryCode) != "AAAAA-BBBBB" {
		t.Error("the proof is not the request's")
	}
}

// rawCall is meCall for an exchange outside the contract, which it does not check.
func rawCall(t *testing.T, h http.Handler, method, path, body string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return w.Code, out
}

// TestCredentialOperations: each operation answers 501 unmounted, TOKEN_INVALID without a
// principal, and the use case's refusals as the contract declares them.
func TestCredentialOperations(t *testing.T) {
	t.Parallel()
	for name, op := range credentialOps {
		if status, _ := rawCall(t, meRig(t, &mePrinc, nil), op[0], op[1], op[2]); status != http.StatusNotImplemented {
			t.Errorf("%s unmounted: %d", name, status)
		}
		if status, _, body := meCall(t, meRig(t, nil, mountCredentials(&fakeCredentials{})), op[0], op[1], op[2]); status != http.StatusUnauthorized || body["code"] != "TOKEN_INVALID" {
			t.Errorf("%s without a principal: %d %v", name, status, body)
		}
		refusals := map[int]error{429: &domain.Error{Code: domain.CodeRateLimited, RetryAfter: time.Minute}}
		if strings.HasPrefix(name, "confirm") {
			refusals[410] = &domain.Error{Code: domain.CodeChallengeClosed}
			refusals[400] = &domain.Error{Code: domain.CodeCodeInvalid}
			if name == "confirmTotpEnrolment" {
				refusals[409] = &domain.Error{Code: domain.CodeMFAStateInvalid}
			}
		} else {
			refusals[403] = &domain.Error{Code: domain.CodeReauthenticationRequired}
			refusals[503] = app.ErrOverloaded
			if name != "changePassword" && name != "removeTotp" {
				refusals[409] = &domain.Error{Code: domain.CodeMFAStateInvalid}
			}
		}
		for want, err := range refusals {
			if status, _, body := meCall(t, meRig(t, &mePrinc, mountCredentials(&fakeCredentials{err: err})), op[0], op[1], op[2]); status != want {
				t.Errorf("%s with %v: %d %v, want %d", name, err, status, body, want)
			}
		}
	}
}

// TestCredentialSecondFactorShape: a second_factor outside the contract's oneOf is 422 before the
// use case runs.
func TestCredentialSecondFactorShape(t *testing.T) {
	t.Parallel()
	for name, op := range credentialOps {
		if strings.HasPrefix(name, "confirm") {
			continue
		}
		f := &fakeCredentials{}
		body := `{"current_password":"the old passphrase","new_password":"the new passphrase","second_factor":{"totp":"123456","recovery_code":"AAAAA-BBBBB"}}`
		if name != "changePassword" {
			body = strings.Replace(body, `"new_password":"the new passphrase",`, "", 1)
		}
		status, got := rawCall(t, meRig(t, &mePrinc, mountCredentials(f)), op[0], op[1], body)
		if status != http.StatusUnprocessableEntity || got["code"] != "VALIDATION_FAILED" || f.change != nil || f.proof != nil {
			t.Errorf("%s: %d %v", name, status, got)
		}
	}
}

// TestCredentialMeta: each operation passes on the caller, the Origin and the client IP, which the
// Origin check, the per-IP limits and the audit need.
func TestCredentialMeta(t *testing.T) {
	t.Parallel()
	const origin = "https://web.example.com"
	for name, op := range credentialOps {
		f := &fakeCredentials{}
		if status, _, body := meCall(t, meRig(t, &mePrinc, mountCredentials(f)), op[0], op[1], op[2], "Origin: "+origin); status >= 300 {
			t.Errorf("%s: %d %v", name, status, body)
			continue
		}
		meta := f.meta
		if f.change != nil {
			meta = f.change.Meta
		} else if f.confirm != nil {
			meta = f.confirm.Meta
		} else if f.enable != nil {
			meta = f.enable.Meta
		}
		if meta.Origin != origin || !meta.IP.IsValid() || f.cur.SessionID != meSession {
			t.Errorf("%s: meta %+v, session %s", name, meta, f.cur.SessionID)
		}
	}
}

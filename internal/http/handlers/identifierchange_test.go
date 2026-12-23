package handlers_test

import (
	"context"
	"net/http"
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

// fakeChanges records what the handlers pass to app.IdentifierChange.
type fakeChanges struct {
	cur    app.CurrentSession
	op     string
	start  app.StartChange
	verify app.PhoneCode
	resend app.PhoneResend
	err    error
}

var (
	changeFlow    = uuid.MustParse("0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7b04")
	changeHandle  = strings.Repeat("h", 43)
	changeStarted = app.ChangeStarted{FlowID: changeFlow, ExpiresAt: time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)}
)

func (f *fakeChanges) StartEmail(_ context.Context, cur app.CurrentSession, cmd app.StartChange) (app.ChangeStarted, error) {
	f.cur, f.start, f.op = cur, cmd, "email"
	return changeStarted, f.err
}

func (f *fakeChanges) StartPhone(_ context.Context, cur app.CurrentSession, cmd app.StartChange) (app.ChangeStarted, error) {
	f.cur, f.start, f.op = cur, cmd, "phone"
	s := changeStarted
	s.Handle = flow.Secret(changeHandle)
	return s, f.err
}

func (f *fakeChanges) VerifyPhone(_ context.Context, cur app.CurrentSession, cmd app.PhoneCode) error {
	f.cur, f.verify = cur, cmd
	return f.err
}

func (f *fakeChanges) ResendPhone(_ context.Context, cur app.CurrentSession, cmd app.PhoneResend) error {
	f.cur, f.resend = cur, cmd
	return f.err
}

func mountChanges(f *fakeChanges) func(*handlers.API) {
	return func(a *handlers.API) { a.WithIdentifierChange(f) }
}

const (
	emailChangePath = "/v1/me/email-changes"
	phoneChangePath = "/v1/me/phone-changes"
	emailChangeBody = `{"current_password":"the old passphrase","new_email":"new@example.net","second_factor":{"totp":"123456"}}`
	phoneChangeBody = `{"current_password":"the old passphrase","new_phone":"+447400999888","second_factor":{"totp":"123456"}}`
)

var (
	phoneVerifyPath = phoneChangePath + "/" + changeFlow.String() + "/verify"
	phoneResendPath = phoneChangePath + "/" + changeFlow.String() + "/resend"
	phoneVerifyBody = `{"handle":"` + changeHandle + `","code":"123456"}`
	phoneResendBody = `{"handle":"` + changeHandle + `"}`
)

// TestStartChangeHandlers: each start passes the proof, the value and the Origin on, and answers
// the flow, with its handle for a phone change only: the links alone continue an email change.
func TestStartChangeHandlers(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		op, path, body, value string
		want                  map[string]any
	}{
		{"email", emailChangePath, emailChangeBody, "new@example.net",
			map[string]any{"flow_id": changeFlow.String(), "expires_at": "2026-12-23T09:00:00Z"}},
		{"phone", phoneChangePath, phoneChangeBody, "+447400999888",
			map[string]any{"flow_id": changeFlow.String(), "expires_at": "2026-12-23T09:00:00Z", "handle": changeHandle}},
	} {
		f := &fakeChanges{}
		status, _, body := meCall(t, meRig(t, &mePrinc, mountChanges(f)), http.MethodPost, c.path, c.body, "Origin: https://web.example.com")
		if diff := cmp.Diff(c.want, body); status != http.StatusAccepted || diff != "" {
			t.Errorf("%s: status %d, body (-want +got):\n%s", c.op, status, diff)
		}
		p := f.start.Proof
		if f.op != c.op || f.start.NewValue != c.value || string(p.CurrentPassword) != "the old passphrase" ||
			p.SecondFactor == nil || string(p.SecondFactor.TOTP) != "123456" {
			t.Errorf("%s: the command does not hold the request's values", c.op)
		}
		if m := f.start.Meta; m.Origin != "https://web.example.com" || !m.IP.IsValid() || f.cur.SessionID != meSession {
			t.Errorf("%s: meta %+v, session %s", c.op, m, f.cur.SessionID)
		}
	}
}

func TestPhoneChangeStepHandlers(t *testing.T) {
	t.Parallel()
	f := &fakeChanges{}
	h := meRig(t, &mePrinc, mountChanges(f))
	if status, _, body := meCall(t, h, http.MethodPost, phoneVerifyPath, phoneVerifyBody); status != http.StatusNoContent {
		t.Fatalf("verify: %d %v", status, body)
	}
	if c := f.verify; c.FlowID != changeFlow || string(c.Handle) != changeHandle || string(c.Code) != "123456" || !c.Meta.IP.IsValid() {
		t.Error("the verify command does not hold the request's values")
	}
	if status, _, body := meCall(t, h, http.MethodPost, phoneResendPath, phoneResendBody); status != http.StatusAccepted {
		t.Fatalf("resend: %d %v", status, body)
	}
	if c := f.resend; c.FlowID != changeFlow || string(c.Handle) != changeHandle || !c.Meta.IP.IsValid() {
		t.Error("the resend command does not hold the request's values")
	}
}

// TestIdentifierChangeRefusals: each operation answers 501 unmounted, TOKEN_INVALID without a
// principal, and the use case's refusals as the contract declares them.
func TestIdentifierChangeRefusals(t *testing.T) {
	t.Parallel()
	limited := &domain.Error{Code: domain.CodeRateLimited, RetryAfter: time.Minute}
	taken, closed := &domain.Error{Code: domain.CodeIdentifierTaken}, &domain.Error{Code: domain.CodeChallengeClosed}
	start := map[int]error{403: &domain.Error{Code: domain.CodeReauthenticationRequired}, 409: taken,
		422: &domain.Error{Code: domain.CodeIdentifierNotAllowed}, 429: limited, 503: app.ErrOverloaded}
	for _, op := range []struct {
		path, body string
		refusals   map[int]error
	}{
		{emailChangePath, emailChangeBody, start},
		{phoneChangePath, phoneChangeBody, start},
		{phoneVerifyPath, phoneVerifyBody, map[int]error{400: &domain.Error{Code: domain.CodeCodeInvalid}, 409: taken, 410: closed, 429: limited}},
		{phoneResendPath, phoneResendBody, map[int]error{410: closed, 429: &domain.Error{Code: domain.CodeResendTooSoon, RetryAfter: time.Minute}}},
	} {
		if status, _ := rawCall(t, meRig(t, &mePrinc, nil), http.MethodPost, op.path, op.body); status != http.StatusNotImplemented {
			t.Errorf("%s unmounted: %d", op.path, status)
		}
		if status, _, body := meCall(t, meRig(t, nil, mountChanges(&fakeChanges{})), http.MethodPost, op.path, op.body); status != http.StatusUnauthorized || body["code"] != "TOKEN_INVALID" {
			t.Errorf("%s without a principal: %d %v", op.path, status, body)
		}
		for want, err := range op.refusals {
			if status, _, body := meCall(t, meRig(t, &mePrinc, mountChanges(&fakeChanges{err: err})), http.MethodPost, op.path, op.body); status != want {
				t.Errorf("%s with %v: %d %v, want %d", op.path, err, status, body, want)
			}
		}
	}
}

// TestIdentifierChangeSecondFactorShape: a second_factor outside the contract's oneOf is 422
// before the use case runs.
func TestIdentifierChangeSecondFactorShape(t *testing.T) {
	t.Parallel()
	for path, body := range map[string]string{emailChangePath: emailChangeBody, phoneChangePath: phoneChangeBody} {
		f := &fakeChanges{}
		both := strings.Replace(body, `{"totp":"123456"}`, `{"totp":"123456","recovery_code":"AAAAA-BBBBB"}`, 1)
		if status, _ := rawCall(t, meRig(t, &mePrinc, mountChanges(f)), http.MethodPost, path, both); status != http.StatusUnprocessableEntity || f.op != "" {
			t.Errorf("%s: %d, use case called %t", path, status, f.op != "")
		}
	}
}

// TestStartEmailChangeAsTyped: the use case, not the decoder, judges the value, so that a malformed
// one is IDENTIFIER_NOT_ALLOWED and an address with a name is not cut down to a valid one.
func TestStartEmailChangeAsTyped(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"nobody", "Bob <new@example.net>"} {
		f := &fakeChanges{err: &domain.Error{Code: domain.CodeIdentifierNotAllowed}}
		status, body := rawCall(t, meRig(t, &mePrinc, mountChanges(f)), http.MethodPost, emailChangePath,
			strings.Replace(emailChangeBody, "new@example.net", value, 1))
		if status != http.StatusUnprocessableEntity || body["code"] != "IDENTIFIER_NOT_ALLOWED" || f.start.NewValue != value {
			t.Errorf("%q: %d %v, the use case got %q", value, status, body, f.start.NewValue)
		}
	}
}

// TestConfirmEmailChangeLinkHandler: an email change's link answers without pending_types, which
// is a registration's.
func TestConfirmEmailChangeLinkHandler(t *testing.T) {
	t.Parallel()
	reg := &fakeRegistration{link: app.LinkConfirmed{Purpose: flow.PurposeEmailChangeNew, FlowID: testFlow, Complete: true}}
	resp := post(t, regRouter(t, reg), "/v1/verification-links/confirm", `{"token":"`+strings.Repeat("t", 43)+`"}`)
	want := `{"complete":true,"flow_id":"` + testFlow.String() + `","purpose":"email_change_new"}` + "\n"
	if resp.status != http.StatusOK || string(resp.body) != want {
		t.Errorf("status %d, body %s; want %s", resp.status, resp.body, want)
	}
}

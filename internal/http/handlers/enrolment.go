package handlers

import (
	"context"
	"net/http"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/http/clientip"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/browser"
)

// Enrolment is forced TOTP enrolment inside a sign-in (TDD-03 §4.1): app.Enrolment.
type Enrolment interface {
	Start(ctx context.Context, cmd app.StartEnrolment) (app.TOTPSetup, error)
	Confirm(ctx context.Context, cmd app.ConfirmEnrolment) (app.Enrolled, error)
}

// WithEnrolment serves forced enrolment with e; without it, its operations answer 501.
func (a *API) WithEnrolment(e Enrolment) { a.enrolment = e }

// StartEnrolment serves POST /v1/sessions/mfa/enrolment: a new secret for the authenticator.
func (a *API) StartEnrolment(ctx context.Context, req gen.StartEnrolmentRequestObject) (gen.StartEnrolmentResponseObject, error) {
	if a.enrolment == nil {
		return nil, gen.ErrNotImplemented
	}
	s, err := a.enrolment.Start(ctx, app.StartEnrolment{Handle: flow.Secret(req.Body.Handle), Origin: browser.Origin(ctx),
		IP: clientip.From(ctx)})
	if err != nil {
		return nil, err
	}
	return totpSetup{gen.TotpSetup{Secret: s.Secret, OtpauthUri: s.URI}}, nil
}

// ConfirmEnrolment serves POST /v1/sessions/mfa/enrolment/confirm: the tokens and the recovery
// codes, shown in this answer only.
func (a *API) ConfirmEnrolment(ctx context.Context, req gen.ConfirmEnrolmentRequestObject) (gen.ConfirmEnrolmentResponseObject, error) {
	if a.enrolment == nil {
		return nil, gen.ErrNotImplemented
	}
	b := req.Body
	e, err := a.enrolment.Confirm(ctx, app.ConfirmEnrolment{Handle: flow.Secret(b.Handle), Code: flow.Secret(b.Code),
		RefreshCookie: replacedCookie(ctx), Origin: browser.Origin(ctx), IP: clientip.From(ctx)})
	if err != nil {
		return nil, err
	}
	t := a.tokens(&e.SignedIn)
	tb := t.body
	return enrolmentComplete{body: gen.EnrolmentComplete{
		AccessToken: tb.AccessToken, TokenType: gen.EnrolmentCompleteTokenType(tb.TokenType), ExpiresIn: tb.ExpiresIn,
		SessionId: tb.SessionId, AccountStatus: tb.AccountStatus, StatusUntil: tb.StatusUntil,
		RefreshToken: tb.RefreshToken, RecoveryCodes: e.RecoveryCodes,
	}, cookies: t.cookies}, nil
}

// totpSetup is the 200 answer of an enrolment start, forced or self-service, sent with Cache-Control: no-store.
type totpSetup struct{ body gen.TotpSetup }

// VisitStartEnrolmentResponse writes the answer.
func (s totpSetup) VisitStartEnrolmentResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusOK, s.body, nil)
}

// VisitStartTotpEnrolmentResponse writes the answer.
func (s totpSetup) VisitStartTotpEnrolmentResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusOK, s.body, nil)
}

// enrolmentComplete is the 200 answer of an enrolment confirmation, with the sign-in's cookies.
type enrolmentComplete struct {
	body    gen.EnrolmentComplete
	cookies []string
}

// VisitConfirmEnrolmentResponse writes the answer.
func (e enrolmentComplete) VisitConfirmEnrolmentResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusOK, e.body, e.cookies)
}

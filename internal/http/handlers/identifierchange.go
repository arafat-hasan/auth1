package handlers

import (
	"context"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/http/gen"
)

// IdentifierChange is the account's own change of email or phone (TDD-02 §7), app.IdentifierChange.
type IdentifierChange interface {
	StartEmail(ctx context.Context, cur app.CurrentSession, cmd app.StartChange) (app.ChangeStarted, error)
	StartPhone(ctx context.Context, cur app.CurrentSession, cmd app.StartChange) (app.ChangeStarted, error)
	VerifyPhone(ctx context.Context, cur app.CurrentSession, cmd app.PhoneCode) error
	ResendPhone(ctx context.Context, cur app.CurrentSession, cmd app.PhoneResend) error
}

// WithIdentifierChange mounts c for the email and phone changes. Without it they answer 501; the
// links of an email change are confirmed by ConfirmVerificationLink.
func (a *API) WithIdentifierChange(c IdentifierChange) { a.identifierChange = c }

// StartEmailChange serves POST /v1/me/email-changes: the flow, without a handle, as the emailed
// links alone continue it.
func (a *API) StartEmailChange(ctx context.Context, req gen.StartEmailChangeRequestObject) (gen.StartEmailChangeResponseObject, error) {
	if a.identifierChange == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, cmd, err := startChange(ctx, req.Body.CurrentPassword, req.Body.SecondFactor, string(req.Body.NewEmail))
	if err != nil {
		return nil, err
	}
	s, err := a.identifierChange.StartEmail(ctx, cur, cmd)
	if err != nil {
		return nil, err
	}
	return gen.StartEmailChange202JSONResponse{FlowId: s.FlowID, ExpiresAt: s.ExpiresAt}, nil
}

// StartPhoneChange serves POST /v1/me/phone-changes.
func (a *API) StartPhoneChange(ctx context.Context, req gen.StartPhoneChangeRequestObject) (gen.StartPhoneChangeResponseObject, error) {
	if a.identifierChange == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, cmd, err := startChange(ctx, req.Body.CurrentPassword, req.Body.SecondFactor, req.Body.NewPhone)
	if err != nil {
		return nil, err
	}
	s, err := a.identifierChange.StartPhone(ctx, cur, cmd)
	if err != nil {
		return nil, err
	}
	return gen.StartPhoneChange202JSONResponse{FlowId: s.FlowID, Handle: string(s.Handle), ExpiresAt: s.ExpiresAt}, nil
}

// startChange is the caller and the command of an email or phone change's start.
func startChange(ctx context.Context, currentPassword string, factor *gen.SecondFactor, value string) (app.CurrentSession, app.StartChange, error) {
	cur, err := currentSession(ctx)
	if err != nil {
		return app.CurrentSession{}, app.StartChange{}, err
	}
	p, err := reauthProof(currentPassword, factor)
	if err != nil {
		return app.CurrentSession{}, app.StartChange{}, err
	}
	return cur, app.StartChange{Proof: p, NewValue: value, Meta: requestMeta(ctx)}, nil
}

// VerifyPhoneChange serves POST /v1/me/phone-changes/{flowId}/verify.
func (a *API) VerifyPhoneChange(ctx context.Context, req gen.VerifyPhoneChangeRequestObject) (gen.VerifyPhoneChangeResponseObject, error) {
	if a.identifierChange == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, err := currentSession(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.identifierChange.VerifyPhone(ctx, cur, app.PhoneCode{FlowID: req.FlowId, Handle: flow.Secret(req.Body.Handle),
		Code: flow.Secret(req.Body.Code), Meta: requestMeta(ctx)}); err != nil {
		return nil, err
	}
	return gen.VerifyPhoneChange204Response{}, nil
}

// ResendPhoneChange serves POST /v1/me/phone-changes/{flowId}/resend.
func (a *API) ResendPhoneChange(ctx context.Context, req gen.ResendPhoneChangeRequestObject) (gen.ResendPhoneChangeResponseObject, error) {
	if a.identifierChange == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, err := currentSession(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.identifierChange.ResendPhone(ctx, cur, app.PhoneResend{FlowID: req.FlowId, Handle: flow.Secret(req.Body.Handle),
		Meta: requestMeta(ctx)}); err != nil {
		return nil, err
	}
	return gen.ResendPhoneChange202Response{}, nil
}

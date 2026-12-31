package handlers

import (
	"context"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/http/clientip"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/browser"
)

// Registration is the registration flow the handlers call (TDD-02 §3): app.Registration.
type Registration interface {
	Start(ctx context.Context, cmd app.StartRegistration) (app.RegistrationStarted, error)
	VerifyCode(ctx context.Context, cmd app.VerifyRegistrationCode) (app.RegistrationProgress, error)
	Resend(ctx context.Context, cmd app.ResendRegistration) error
	ConfirmLink(ctx context.Context, cmd app.ConfirmLink) (app.LinkConfirmed, error)
	RequestResume(ctx context.Context, cmd app.RequestResume) error
	VerifyResume(ctx context.Context, cmd app.VerifyResume) (app.FlowResumed, error)
	Complete(ctx context.Context, cmd app.CompleteRegistration) (app.SignInResult, error)
}

// StartRegistration serves POST /v1/registrations.
func (a *API) StartRegistration(ctx context.Context, req gen.StartRegistrationRequestObject) (gen.StartRegistrationResponseObject, error) {
	if a.registration == nil {
		return nil, gen.ErrNotImplemented
	}
	b := req.Body
	switch {
	case b.DisplayName == "":
		return nil, badField("display_name", domain.FieldRequired)
	case !validDisplayName(b.DisplayName):
		return nil, badField("display_name", domain.FieldNotAllowed)
	}
	s, err := a.registration.Start(ctx, app.StartRegistration{
		ClientID: b.ClientId, DisplayName: b.DisplayName, Locale: b.Locale, Identifiers: b.Identifiers,
		Password: flow.Secret(b.Password), Origin: browser.Origin(ctx), IP: clientip.From(ctx),
	})
	if err != nil {
		return nil, err
	}
	return gen.StartRegistration201JSONResponse{
		FlowId: s.FlowID, Handle: string(s.Handle), PendingTypes: s.PendingTypes, ExpiresAt: s.ExpiresAt,
	}, nil
}

// VerifyRegistrationCode serves POST /v1/registrations/{flowId}/verify.
func (a *API) VerifyRegistrationCode(ctx context.Context, req gen.VerifyRegistrationCodeRequestObject) (gen.VerifyRegistrationCodeResponseObject, error) {
	if a.registration == nil {
		return nil, gen.ErrNotImplemented
	}
	b := req.Body
	p, err := a.registration.VerifyCode(ctx, app.VerifyRegistrationCode{
		FlowID: req.FlowId, Handle: flow.Secret(b.Handle), IdentifierType: b.IdentifierType, Code: flow.Secret(b.Code),
		Origin: browser.Origin(ctx), IP: clientip.From(ctx),
	})
	if err != nil {
		return nil, err
	}
	return gen.VerifyRegistrationCode200JSONResponse{PendingTypes: p.PendingTypes}, nil
}

// ResendRegistrationVerification serves POST /v1/registrations/{flowId}/resend.
func (a *API) ResendRegistrationVerification(ctx context.Context, req gen.ResendRegistrationVerificationRequestObject) (gen.ResendRegistrationVerificationResponseObject, error) {
	if a.registration == nil {
		return nil, gen.ErrNotImplemented
	}
	b := req.Body
	if err := a.registration.Resend(ctx, app.ResendRegistration{
		FlowID: req.FlowId, Handle: flow.Secret(b.Handle), IdentifierType: b.IdentifierType,
		Origin: browser.Origin(ctx), IP: clientip.From(ctx),
	}); err != nil {
		return nil, err
	}
	return gen.ResendRegistrationVerification202Response{}, nil
}

// ConfirmVerificationLink serves POST /v1/verification-links/confirm.
func (a *API) ConfirmVerificationLink(ctx context.Context, req gen.ConfirmVerificationLinkRequestObject) (gen.ConfirmVerificationLinkResponseObject, error) {
	if a.registration == nil {
		return nil, gen.ErrNotImplemented
	}
	c, err := a.registration.ConfirmLink(ctx, app.ConfirmLink{Token: flow.Secret(req.Body.Token), Origin: browser.Origin(ctx),
		IP: clientip.From(ctx)})
	if err != nil {
		return nil, err
	}
	out := gen.ConfirmVerificationLink200JSONResponse{
		Purpose: gen.LinkConfirmedPurpose(c.Purpose), FlowId: c.FlowID, Complete: c.Complete, Accepted: c.Accepted,
	}
	if c.PendingTypes != nil { // nil for an email change
		out.PendingTypes = &c.PendingTypes
	}
	if c.Handle != nil {
		h := string(c.Handle)
		out.Handle = &h
	}
	return out, nil
}

// RequestRegistrationResume serves POST /v1/registrations/resume: 202 whatever is found.
func (a *API) RequestRegistrationResume(ctx context.Context, req gen.RequestRegistrationResumeRequestObject) (gen.RequestRegistrationResumeResponseObject, error) {
	if a.registration == nil {
		return nil, gen.ErrNotImplemented
	}
	b := req.Body
	if err := a.registration.RequestResume(ctx, app.RequestResume{
		ClientID: b.ClientId, IdentifierType: b.Identifier.Type, Value: b.Identifier.Value,
		Origin: browser.Origin(ctx), IP: clientip.From(ctx),
	}); err != nil {
		return nil, err
	}
	return gen.RequestRegistrationResume202Response{}, nil
}

// VerifyRegistrationResume serves POST /v1/registrations/resume/verify.
func (a *API) VerifyRegistrationResume(ctx context.Context, req gen.VerifyRegistrationResumeRequestObject) (gen.VerifyRegistrationResumeResponseObject, error) {
	if a.registration == nil {
		return nil, gen.ErrNotImplemented
	}
	b := req.Body
	r, err := a.registration.VerifyResume(ctx, app.VerifyResume{
		IdentifierType: b.Identifier.Type, Value: b.Identifier.Value, Code: flow.Secret(b.Code),
		Origin: browser.Origin(ctx), IP: clientip.From(ctx),
	})
	if err != nil {
		return nil, err
	}
	return gen.VerifyRegistrationResume200JSONResponse{
		FlowId: r.FlowID, Kind: gen.FlowResumedKind(r.Kind), Accepted: r.Accepted, Handle: string(r.Handle),
		PendingTypes: r.PendingTypes, ExpiresAt: r.ExpiresAt,
	}, nil
}

// CompleteRegistration serves POST /v1/registrations/{flowId}/complete: the tokens, or the
// enrolment step on a client that requires MFA.
func (a *API) CompleteRegistration(ctx context.Context, req gen.CompleteRegistrationRequestObject) (gen.CompleteRegistrationResponseObject, error) {
	if a.registration == nil {
		return nil, gen.ErrNotImplemented
	}
	res, err := a.registration.Complete(ctx, app.CompleteRegistration{FlowID: req.FlowId, Handle: flow.Secret(req.Body.Handle),
		Origin: browser.Origin(ctx), IP: clientip.From(ctx)})
	if err != nil {
		return nil, err
	}
	if s := res.Step; s != nil {
		return stepAnswer(s), nil
	}
	return a.tokens(res.Tokens), nil
}

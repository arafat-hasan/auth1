package handlers

import (
	"context"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/http/clientip"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/browser"
)

// Recovery is the password reset the handlers call (TDD-02 §6): app.Recovery.
type Recovery interface {
	Request(ctx context.Context, cmd app.RequestReset) error
	Start(ctx context.Context, cmd app.StartReset) (app.ResetStarted, error)
	Complete(ctx context.Context, cmd app.CompleteReset) error
}

// WithRecovery serves the password reset operations with r; nil leaves them answering 501.
func (a *API) WithRecovery(r Recovery) *API {
	a.recovery = r
	return a
}

// RequestPasswordReset serves POST /v1/password-resets. It answers 202 whatever the account's
// state, and whether or not a link was sent (TDD-02 §6 step 1).
func (a *API) RequestPasswordReset(ctx context.Context, req gen.RequestPasswordResetRequestObject) (gen.RequestPasswordResetResponseObject, error) {
	if a.recovery == nil {
		return nil, gen.ErrNotImplemented
	}
	err := a.recovery.Request(ctx, app.RequestReset{ClientID: req.Body.ClientId, Value: req.Body.Value,
		Origin: browser.Origin(ctx), IP: clientip.From(ctx)})
	if err != nil {
		return nil, err
	}
	return gen.RequestPasswordReset202Response{}, nil
}

// StartPasswordReset serves POST /v1/password-resets/start: it opens the link and says which
// proof completing the reset needs.
func (a *API) StartPasswordReset(ctx context.Context, req gen.StartPasswordResetRequestObject) (gen.StartPasswordResetResponseObject, error) {
	if a.recovery == nil {
		return nil, gen.ErrNotImplemented
	}
	s, err := a.recovery.Start(ctx, app.StartReset{Token: flow.Secret(req.Body.Token), Origin: browser.Origin(ctx),
		IP: clientip.From(ctx)})
	if err != nil {
		return nil, err
	}
	resp := gen.StartPasswordReset200JSONResponse{FlowId: s.FlowID, Proof: gen.ResetStartedProof(s.Proof)}
	if s.Proof == flow.ProofSMS {
		resp.MaskedPhone = &s.MaskedPhone
	}
	return resp, nil
}

// CompletePasswordReset serves POST /v1/password-resets/{flowId}/complete. A second_factor
// outside the contract's oneOf is 422 before the use case counts anything.
func (a *API) CompletePasswordReset(ctx context.Context, req gen.CompletePasswordResetRequestObject) (gen.CompletePasswordResetResponseObject, error) {
	if a.recovery == nil {
		return nil, gen.ErrNotImplemented
	}
	b := req.Body
	cmd := app.CompleteReset{FlowID: req.FlowId, Token: flow.Secret(b.Token), NewPassword: flow.Secret(b.NewPassword),
		Origin: browser.Origin(ctx), IP: clientip.From(ctx)}
	if b.SecondFactor != nil {
		v, err := secondFactorValue(*b.SecondFactor)
		if err != nil {
			return nil, err
		}
		cmd.Factor = v
	}
	if b.Code != nil {
		cmd.Code = flow.Secret(*b.Code)
	}
	if err := a.recovery.Complete(ctx, cmd); err != nil {
		return nil, err
	}
	return gen.CompletePasswordReset204Response{}, nil
}

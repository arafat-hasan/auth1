package handlers

import (
	"context"
	"net/http"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/http/gen"
)

// PasswordChange is the account's own change of password (TDD-03 §1.5), app.PasswordChange.
type PasswordChange interface {
	Change(ctx context.Context, cur app.CurrentSession, cmd app.ChangePassword) error
}

// WithPasswordChange mounts p for POST /v1/me/password. Without it the operation answers 501.
func (a *API) WithPasswordChange(p PasswordChange) { a.passwordChange = p }

// MyTOTP is what the account does to its own TOTP factor (TDD-03 §4.2, §5.2–§5.4), app.MyTOTP.
type MyTOTP interface {
	Enable(ctx context.Context, cur app.CurrentSession, p app.ReauthProof, meta app.RequestMeta) (app.TOTPSetup, error)
	ConfirmEnable(ctx context.Context, cur app.CurrentSession, cmd app.ConfirmTOTP) (app.RecoveryCodes, error)
	Remove(ctx context.Context, cur app.CurrentSession, p app.ReauthProof, meta app.RequestMeta) error
	StartReplacement(ctx context.Context, cur app.CurrentSession, p app.ReauthProof, meta app.RequestMeta) (app.TOTPReplacement, error)
	ConfirmReplacement(ctx context.Context, cur app.CurrentSession, cmd app.ConfirmReplacement) error
	RegenerateRecoveryCodes(ctx context.Context, cur app.CurrentSession, p app.ReauthProof, meta app.RequestMeta) (app.RecoveryCodes, error)
}

// WithMyTOTP mounts m for enabling, replacing and removing TOTP and for the recovery-code
// regeneration. Without it they answer 501.
func (a *API) WithMyTOTP(m MyTOTP) { a.myTOTP = m }

// reauthProof is the proof a sensitive operation's body carries; a second_factor outside the
// contract's oneOf is VALIDATION_FAILED, before anything is counted.
func reauthProof(currentPassword string, factor *gen.SecondFactor) (app.ReauthProof, error) {
	p := app.ReauthProof{CurrentPassword: flow.Secret(currentPassword)}
	if factor != nil {
		v, err := secondFactorValue(*factor)
		if err != nil {
			return app.ReauthProof{}, err
		}
		p.SecondFactor = &v
	}
	return p, nil
}

// ChangePassword serves POST /v1/me/password.
func (a *API) ChangePassword(ctx context.Context, req gen.ChangePasswordRequestObject) (gen.ChangePasswordResponseObject, error) {
	if a.passwordChange == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, err := currentSession(ctx)
	if err != nil {
		return nil, err
	}
	p, err := reauthProof(req.Body.CurrentPassword, req.Body.SecondFactor)
	if err != nil {
		return nil, err
	}
	if err := a.passwordChange.Change(ctx, cur, app.ChangePassword{Proof: p, NewPassword: flow.Secret(req.Body.NewPassword),
		Meta: requestMeta(ctx)}); err != nil {
		return nil, err
	}
	return gen.ChangePassword204Response{}, nil
}

// StartTotpEnrolment serves POST /v1/me/totp: the new secret, shown in this answer only.
func (a *API) StartTotpEnrolment(ctx context.Context, req gen.StartTotpEnrolmentRequestObject) (gen.StartTotpEnrolmentResponseObject, error) {
	if a.myTOTP == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, err := currentSession(ctx)
	if err != nil {
		return nil, err
	}
	p, err := reauthProof(req.Body.CurrentPassword, req.Body.SecondFactor)
	if err != nil {
		return nil, err
	}
	s, err := a.myTOTP.Enable(ctx, cur, p, requestMeta(ctx))
	if err != nil {
		return nil, err
	}
	return totpSetup{gen.TotpSetup{Secret: s.Secret, OtpauthUri: s.URI}}, nil
}

// ConfirmTotpEnrolment serves POST /v1/me/totp/confirm: the recovery codes, shown in this answer
// only.
func (a *API) ConfirmTotpEnrolment(ctx context.Context, req gen.ConfirmTotpEnrolmentRequestObject) (gen.ConfirmTotpEnrolmentResponseObject, error) {
	if a.myTOTP == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, err := currentSession(ctx)
	if err != nil {
		return nil, err
	}
	codes, err := a.myTOTP.ConfirmEnable(ctx, cur, app.ConfirmTOTP{Code: flow.Secret(req.Body.Code), Meta: requestMeta(ctx)})
	if err != nil {
		return nil, err
	}
	return recoveryCodes{gen.RecoveryCodes{RecoveryCodes: codes}}, nil
}

// RemoveTotp serves DELETE /v1/me/totp.
func (a *API) RemoveTotp(ctx context.Context, req gen.RemoveTotpRequestObject) (gen.RemoveTotpResponseObject, error) {
	if a.myTOTP == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, err := currentSession(ctx)
	if err != nil {
		return nil, err
	}
	p, err := reauthProof(req.Body.CurrentPassword, req.Body.SecondFactor)
	if err != nil {
		return nil, err
	}
	if err := a.myTOTP.Remove(ctx, cur, p, requestMeta(ctx)); err != nil {
		return nil, err
	}
	return gen.RemoveTotp204Response{}, nil
}

// StartTotpReplacement serves POST /v1/me/totp/replacement: the handle and the new secret,
// shown in this answer only.
func (a *API) StartTotpReplacement(ctx context.Context, req gen.StartTotpReplacementRequestObject) (gen.StartTotpReplacementResponseObject, error) {
	if a.myTOTP == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, err := currentSession(ctx)
	if err != nil {
		return nil, err
	}
	p, err := reauthProof(req.Body.CurrentPassword, req.Body.SecondFactor)
	if err != nil {
		return nil, err
	}
	r, err := a.myTOTP.StartReplacement(ctx, cur, p, requestMeta(ctx))
	if err != nil {
		return nil, err
	}
	return totpReplacementStarted{gen.TotpReplacementStarted{FlowId: r.FlowID, Handle: string(r.Handle), ExpiresAt: r.ExpiresAt,
		Secret: r.Setup.Secret, OtpauthUri: r.Setup.URI}}, nil
}

// ConfirmTotpReplacement serves POST /v1/me/totp/replacement/{flowId}/confirm.
func (a *API) ConfirmTotpReplacement(ctx context.Context, req gen.ConfirmTotpReplacementRequestObject) (gen.ConfirmTotpReplacementResponseObject, error) {
	if a.myTOTP == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, err := currentSession(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.myTOTP.ConfirmReplacement(ctx, cur, app.ConfirmReplacement{FlowID: req.FlowId, Handle: flow.Secret(req.Body.Handle),
		Code: flow.Secret(req.Body.Code), Meta: requestMeta(ctx)}); err != nil {
		return nil, err
	}
	return gen.ConfirmTotpReplacement204Response{}, nil
}

// RegenerateRecoveryCodes serves POST /v1/me/recovery-codes: the new codes, shown in this
// answer only.
func (a *API) RegenerateRecoveryCodes(ctx context.Context, req gen.RegenerateRecoveryCodesRequestObject) (gen.RegenerateRecoveryCodesResponseObject, error) {
	if a.myTOTP == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, err := currentSession(ctx)
	if err != nil {
		return nil, err
	}
	p, err := reauthProof(req.Body.CurrentPassword, req.Body.SecondFactor)
	if err != nil {
		return nil, err
	}
	codes, err := a.myTOTP.RegenerateRecoveryCodes(ctx, cur, p, requestMeta(ctx))
	if err != nil {
		return nil, err
	}
	return recoveryCodes{gen.RecoveryCodes{RecoveryCodes: codes}}, nil
}

// totpReplacementStarted is the 200 answer of a replacement's start, sent with Cache-Control:
// no-store.
type totpReplacementStarted struct{ body gen.TotpReplacementStarted }

// VisitStartTotpReplacementResponse writes the answer.
func (r totpReplacementStarted) VisitStartTotpReplacementResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusOK, r.body, nil)
}

// recoveryCodes is the 200 answer that shows new recovery codes, sent with Cache-Control: no-store.
type recoveryCodes struct{ body gen.RecoveryCodes }

// VisitConfirmTotpEnrolmentResponse writes the answer.
func (r recoveryCodes) VisitConfirmTotpEnrolmentResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusOK, r.body, nil)
}

// VisitRegenerateRecoveryCodesResponse writes the answer.
func (r recoveryCodes) VisitRegenerateRecoveryCodesResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusOK, r.body, nil)
}

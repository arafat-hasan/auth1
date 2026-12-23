package handlers

import (
	"context"
	"net/http"
	"slices"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/idempotency"
	"github.com/arafat-hasan/auth1/internal/http/problem"
)

// AccountControl is account control (TDD-05 §6), app.AccountControl. Each method runs under the
// write's Idempotency-Key and returns the response to send: what render gave now, or before.
type AccountControl interface {
	SetStatus(ctx context.Context, w app.ServiceWrite, cmd app.SetStatus, render app.RenderRecord) (app.IdempotentResponse, error)
	SetRoles(ctx context.Context, w app.ServiceWrite, cmd app.SetRoles, render app.RenderRecord) (app.IdempotentResponse, error)
	RevokeSessions(ctx context.Context, w app.ServiceWrite, accountID uuid.UUID, render app.RenderEmpty) (app.IdempotentResponse, error)
	ResetMFA(ctx context.Context, w app.ServiceWrite, accountID uuid.UUID, render app.RenderEmpty) (app.IdempotentResponse, error)
	Close(ctx context.Context, w app.ServiceWrite, accountID uuid.UUID, render app.RenderEmpty) (app.IdempotentResponse, error)
}

// WithAccountControl returns a with c serving the account control operations, whose refusals pw
// renders. Without it they answer 501.
func (a *API) WithAccountControl(c AccountControl, pw *problem.Writer) *API {
	a.accountControl, a.problems = c, pw
	return a
}

// The responses of the account control operations, stored or fresh.
type (
	setStatusResponse      struct{ idempotency.Response }
	setRolesResponse       struct{ idempotency.Response }
	revokeSessionsResponse struct{ idempotency.Response }
	resetMFAResponse       struct{ idempotency.Response }
	deleteAccountResponse  struct{ idempotency.Response }
)

func (r setStatusResponse) VisitSetAccountStatusResponse(w http.ResponseWriter) error {
	return r.Write(w)
}

func (r setRolesResponse) VisitSetAccountRolesResponse(w http.ResponseWriter) error {
	return r.Write(w)
}

func (r revokeSessionsResponse) VisitRevokeAccountSessionsResponse(w http.ResponseWriter) error {
	return r.Write(w)
}

func (r resetMFAResponse) VisitResetAccountMfaResponse(w http.ResponseWriter) error {
	return r.Write(w)
}

func (r deleteAccountResponse) VisitDeleteAccountResponse(w http.ResponseWriter) error {
	return r.Write(w)
}

// serviceWrite is who writes, and the key the Idempotency-Key middleware found.
func serviceWrite(ctx context.Context) (app.ServiceWrite, error) {
	c, err := serviceCaller(ctx)
	if err != nil {
		return app.ServiceWrite{}, err
	}
	// Without the middleware there is no key: Run refuses the empty request.
	req, _ := idempotency.From(ctx)
	return app.ServiceWrite{Caller: c, Request: req}, nil
}

// renderRecord renders an operation's record as ok does, or its refusal.
func (a *API) renderRecord(ctx context.Context, ok func(gen.DirectoryAccount) func(http.ResponseWriter) error) app.RenderRecord {
	return func(rec app.DirectoryRecord, err error) (app.IdempotentResponse, error) {
		if err != nil {
			return idempotency.RenderError(ctx, a.problems, err)
		}
		return idempotency.Render(ok(directoryAccounts([]app.DirectoryRecord{rec})[0]))
	}
}

// renderEmpty renders an operation without a body as ok does, or its refusal.
func (a *API) renderEmpty(ctx context.Context, ok func(http.ResponseWriter) error) app.RenderEmpty {
	return func(err error) (app.IdempotentResponse, error) {
		if err != nil {
			return idempotency.RenderError(ctx, a.problems, err)
		}
		return idempotency.Render(ok)
	}
}

// badField is VALIDATION_FAILED on one field of a request. It is answered before the use case, so
// a service write uses no key.
func badField(field, code string) error {
	return &domain.Error{Code: domain.CodeValidationFailed, Detail: "The request is not valid.",
		Fields: []domain.FieldError{{Field: field, Code: code}}}
}

// SetAccountStatus serves PUT /v1/accounts/{accountId}/status. The caller middleware has already
// checked accounts:status:write; the transition's own rules are the use case's.
func (a *API) SetAccountStatus(ctx context.Context, req gen.SetAccountStatusRequestObject) (gen.SetAccountStatusResponseObject, error) {
	if a.accountControl == nil {
		return a.Stub.SetAccountStatus(ctx, req)
	}
	b := deref(req.Body)
	if b.Status == "" {
		return nil, badField("status", domain.FieldRequired)
	}
	w, err := serviceWrite(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := a.accountControl.SetStatus(ctx, w, app.SetStatus{AccountID: req.AccountId,
		Change:         account.Change{To: account.Status(b.Status), ReasonCode: deref(b.ReasonCode), Until: b.Until},
		RevokeSessions: deref(b.RevokeSessions),
	}, a.renderRecord(ctx, func(acc gen.DirectoryAccount) func(http.ResponseWriter) error {
		return gen.SetAccountStatus200JSONResponse(acc).VisitSetAccountStatusResponse
	}))
	if err != nil {
		return nil, err
	}
	return setStatusResponse{idempotency.Response{IdempotentResponse: resp}}, nil
}

// validRoles reports whether each of roles is a role name, named once.
func validRoles(roles []string) bool {
	for i, r := range roles {
		if !rolePattern.MatchString(r) || slices.Contains(roles[:i], r) {
			return false
		}
	}
	return true
}

// SetAccountRoles serves PUT /v1/accounts/{accountId}/roles. A missing roles is refused, never
// read as the empty set, which removes every role.
func (a *API) SetAccountRoles(ctx context.Context, req gen.SetAccountRolesRequestObject) (gen.SetAccountRolesResponseObject, error) {
	if a.accountControl == nil {
		return a.Stub.SetAccountRoles(ctx, req)
	}
	roles := deref(req.Body).Roles
	if roles == nil {
		return nil, badField("roles", domain.FieldRequired)
	}
	if !validRoles(roles) {
		return nil, badField("roles", domain.FieldNotAllowed)
	}
	w, err := serviceWrite(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := a.accountControl.SetRoles(ctx, w, app.SetRoles{AccountID: req.AccountId, Roles: roles},
		a.renderRecord(ctx, func(acc gen.DirectoryAccount) func(http.ResponseWriter) error {
			return gen.SetAccountRoles200JSONResponse(acc).VisitSetAccountRolesResponse
		}))
	if err != nil {
		return nil, err
	}
	return setRolesResponse{idempotency.Response{IdempotentResponse: resp}}, nil
}

// RevokeAccountSessions serves POST /v1/accounts/{accountId}/sessions/revoke.
func (a *API) RevokeAccountSessions(ctx context.Context, req gen.RevokeAccountSessionsRequestObject) (gen.RevokeAccountSessionsResponseObject, error) {
	if a.accountControl == nil {
		return a.Stub.RevokeAccountSessions(ctx, req)
	}
	w, err := serviceWrite(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := a.accountControl.RevokeSessions(ctx, w, req.AccountId, a.renderEmpty(ctx, gen.RevokeAccountSessions204Response{}.VisitRevokeAccountSessionsResponse))
	if err != nil {
		return nil, err
	}
	return revokeSessionsResponse{idempotency.Response{IdempotentResponse: resp}}, nil
}

// ResetAccountMfa serves POST /v1/accounts/{accountId}/mfa/reset.
func (a *API) ResetAccountMfa(ctx context.Context, req gen.ResetAccountMfaRequestObject) (gen.ResetAccountMfaResponseObject, error) {
	if a.accountControl == nil {
		return a.Stub.ResetAccountMfa(ctx, req)
	}
	w, err := serviceWrite(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := a.accountControl.ResetMFA(ctx, w, req.AccountId, a.renderEmpty(ctx, gen.ResetAccountMfa204Response{}.VisitResetAccountMfaResponse))
	if err != nil {
		return nil, err
	}
	return resetMFAResponse{idempotency.Response{IdempotentResponse: resp}}, nil
}

// DeleteAccount serves DELETE /v1/accounts/{accountId}, which closes the account.
func (a *API) DeleteAccount(ctx context.Context, req gen.DeleteAccountRequestObject) (gen.DeleteAccountResponseObject, error) {
	if a.accountControl == nil {
		return a.Stub.DeleteAccount(ctx, req)
	}
	w, err := serviceWrite(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := a.accountControl.Close(ctx, w, req.AccountId, a.renderEmpty(ctx, gen.DeleteAccount204Response{}.VisitDeleteAccountResponse))
	if err != nil {
		return nil, err
	}
	return deleteAccountResponse{idempotency.Response{IdempotentResponse: resp}}, nil
}

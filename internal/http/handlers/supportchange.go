package handlers

import (
	"context"
	"net/http"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/idempotency"
	"github.com/arafat-hasan/auth1/internal/http/problem"
)

// SupportChange starts identifier changes for support (TDD-02 §7.2), app.SupportChange.
type SupportChange interface {
	Start(ctx context.Context, w app.ServiceWrite, cmd app.StartSupportChange, render app.RenderChange) (app.IdempotentResponse, error)
}

// WithSupportChange returns a with s serving the support identifier change, whose refusals pw
// renders. Without it the operation answers 501.
func (a *API) WithSupportChange(s SupportChange, pw *problem.Writer) *API {
	a.supportChange, a.problems = s, pw
	return a
}

// supportChangeResponse is the response of a started change, stored or fresh.
type supportChangeResponse struct{ idempotency.Response }

func (r supportChangeResponse) VisitStartSupportIdentifierChangeResponse(w http.ResponseWriter) error {
	return r.Write(w)
}

// StartSupportIdentifierChange serves POST /v1/accounts/{accountId}/identifier-changes. The caller
// middleware has already checked accounts:identifiers:write. The answer never has a handle: only
// the link in the new mailbox confirms the change.
func (a *API) StartSupportIdentifierChange(ctx context.Context, req gen.StartSupportIdentifierChangeRequestObject) (gen.StartSupportIdentifierChangeResponseObject, error) {
	if a.supportChange == nil {
		return a.Stub.StartSupportIdentifierChange(ctx, req)
	}
	b := deref(req.Body)
	switch {
	case b.ClientId == "":
		return nil, badField("client_id", domain.FieldRequired)
	case b.Identifier.Type == "":
		return nil, badField("identifier.type", domain.FieldRequired)
	case b.Identifier.Value == "":
		return nil, badField("identifier.value", domain.FieldRequired)
	}
	w, err := serviceWrite(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := a.supportChange.Start(ctx, w, app.StartSupportChange{AccountID: req.AccountId, ClientID: b.ClientId,
		Type: string(b.Identifier.Type), Value: b.Identifier.Value},
		func(s app.ChangeStarted, err error) (app.IdempotentResponse, error) {
			if err != nil {
				return idempotency.RenderError(ctx, a.problems, err)
			}
			return idempotency.Render(gen.StartSupportIdentifierChange202JSONResponse{FlowId: s.FlowID, ExpiresAt: s.ExpiresAt}.
				VisitStartSupportIdentifierChangeResponse)
		})
	if err != nil {
		return nil, err
	}
	return supportChangeResponse{idempotency.Response{IdempotentResponse: resp}}, nil
}

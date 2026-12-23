package handlers

import (
	"context"
	"net/http"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/http/clientip"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/browser"
	"github.com/arafat-hasan/auth1/internal/http/middleware/idempotency"
	"github.com/arafat-hasan/auth1/internal/http/problem"
)

// Invitations creates and accepts invitations (TDD-02 §8): app.Invitations. Create runs under the
// write's Idempotency-Key and returns the response to send; a refusal by the send limits comes back
// as its error, stored nowhere.
type Invitations interface {
	Create(ctx context.Context, w app.ServiceWrite, cmd app.CreateInvitation, render app.RenderRecord) (app.IdempotentResponse, error)
	Accept(ctx context.Context, cmd app.AcceptInvitation) (app.RegistrationStarted, error)
}

// WithInvitations returns a with i serving the invitation operations, whose refusals pw renders.
// Without it they answer 501.
func (a *API) WithInvitations(i Invitations, pw *problem.Writer) *API {
	a.invitations, a.problems = i, pw
	return a
}

// createInvitationResponse is the response of an invitation, stored or fresh.
type createInvitationResponse struct{ idempotency.Response }

func (r createInvitationResponse) VisitCreateInvitationResponse(w http.ResponseWriter) error {
	return r.Write(w)
}

// CreateInvitation serves POST /v1/invitations. The caller middleware has already checked
// accounts:invite.
func (a *API) CreateInvitation(ctx context.Context, req gen.CreateInvitationRequestObject) (gen.CreateInvitationResponseObject, error) {
	if a.invitations == nil {
		return a.Stub.CreateInvitation(ctx, req)
	}
	b := deref(req.Body)
	switch {
	case b.Email == "":
		return nil, badField("email", domain.FieldRequired)
	case b.DisplayName == "":
		return nil, badField("display_name", domain.FieldRequired)
	case !validDisplayName(b.DisplayName):
		return nil, badField("display_name", domain.FieldNotAllowed)
	case b.ClientId == "":
		return nil, badField("client_id", domain.FieldRequired)
	case len(b.Roles) == 0:
		return nil, badField("roles", domain.FieldRequired)
	case !validRoles(b.Roles):
		return nil, badField("roles", domain.FieldNotAllowed)
	}
	w, err := serviceWrite(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := a.invitations.Create(ctx, w, app.CreateInvitation{Email: string(b.Email), DisplayName: b.DisplayName,
		ClientID: b.ClientId, Roles: b.Roles, Locale: deref(b.Locale)},
		a.renderRecord(ctx, func(acc gen.DirectoryAccount) func(http.ResponseWriter) error {
			return gen.CreateInvitation201JSONResponse(acc).VisitCreateInvitationResponse
		}))
	if err != nil {
		return nil, err
	}
	return createInvitationResponse{idempotency.Response{IdempotentResponse: resp}}, nil
}

// AcceptInvitation serves POST /v1/invitations/accept. The invitation is named by the link's token,
// or by the flow_id and handle of a resume, never by both.
func (a *API) AcceptInvitation(ctx context.Context, req gen.AcceptInvitationRequestObject) (gen.AcceptInvitationResponseObject, error) {
	if a.invitations == nil {
		return nil, gen.ErrNotImplemented
	}
	b := deref(req.Body)
	token, handle := deref(b.Token), deref(b.Handle)
	resumed := b.FlowId != nil || handle != ""
	switch {
	case token != "" && resumed:
		return nil, badField("token", domain.FieldNotAllowed)
	case token == "" && !resumed:
		return nil, badField("token", domain.FieldRequired)
	case token == "" && b.FlowId == nil:
		return nil, badField("flow_id", domain.FieldRequired)
	case token == "" && handle == "":
		return nil, badField("handle", domain.FieldRequired)
	case b.Password == "":
		return nil, badField("password", domain.FieldRequired)
	}
	s, err := a.invitations.Accept(ctx, app.AcceptInvitation{Token: flow.Secret(token), FlowID: deref(b.FlowId),
		Handle: flow.Secret(handle), Password: flow.Secret(b.Password), Identifiers: deref(b.Identifiers),
		Locale: deref(b.Locale), Origin: browser.Origin(ctx), IP: clientip.From(ctx)})
	if err != nil {
		return nil, err
	}
	return gen.AcceptInvitation200JSONResponse{
		FlowId: s.FlowID, Handle: string(s.Handle), PendingTypes: s.PendingTypes, ExpiresAt: s.ExpiresAt,
	}, nil
}

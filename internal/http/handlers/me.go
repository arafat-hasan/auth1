package handlers

import (
	"context"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/bearer"
)

// Me is the signed-in account's own operations (TDD-04 §2), app.Me.
type Me interface {
	Get(ctx context.Context, cur app.CurrentSession) (app.Profile, error)
	Sessions(ctx context.Context, cur app.CurrentSession) ([]app.SessionView, error)
}

// WithMe mounts m for GET /v1/me and GET /v1/me/sessions. Without it they answer 501.
func (a *API) WithMe(m Me) { a.me = m }

// errNoPrincipal refuses a bearer operation reached without the bearer middleware's principal.
var errNoPrincipal = &domain.Error{Code: domain.CodeTokenInvalid, Detail: "No access token was sent."}

// currentSession is the request's principal as the use cases take it; TOKEN_INVALID without one.
func currentSession(ctx context.Context) (app.CurrentSession, error) {
	p, ok := bearer.From(ctx)
	if !ok {
		return app.CurrentSession{}, errNoPrincipal
	}
	return app.CurrentSession{AccountID: p.AccountID, SessionID: p.SessionID, ClientID: p.ClientID, Restricted: p.Restricted}, nil
}

// GetMe serves GET /v1/me.
func (a *API) GetMe(ctx context.Context, _ gen.GetMeRequestObject) (gen.GetMeResponseObject, error) {
	if a.me == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, err := currentSession(ctx)
	if err != nil {
		return nil, err
	}
	p, err := a.me.Get(ctx, cur)
	if err != nil {
		return nil, err
	}
	return gen.GetMe200JSONResponse(meBody(p)), nil
}

// ListMySessions serves GET /v1/me/sessions.
func (a *API) ListMySessions(ctx context.Context, _ gen.ListMySessionsRequestObject) (gen.ListMySessionsResponseObject, error) {
	if a.me == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, err := currentSession(ctx)
	if err != nil {
		return nil, err
	}
	list, err := a.me.Sessions(ctx, cur)
	if err != nil {
		return nil, err
	}
	out := gen.ListMySessions200JSONResponse{Sessions: make([]gen.Session, 0, len(list))}
	for _, s := range list {
		gs := gen.Session{SessionId: s.ID, ClientId: s.ClientID, CreatedAt: s.CreatedAt, LastUsedAt: s.LastUsedAt, Current: s.Current}
		if s.UserAgent != "" {
			gs.UserAgent = &s.UserAgent
		}
		out.Sessions = append(out.Sessions, gs)
	}
	return out, nil
}

// meBody is the contract's Me for p.
func meBody(p app.Profile) gen.Me {
	out := gen.Me{
		AccountId: p.AccountID, DisplayName: p.DisplayName, Status: gen.SessionStatus(p.Status), StatusUntil: p.StatusUntil,
		Locale: p.Locale, MfaEnrolled: p.MFAEnrolled, RecoveryCodesRemaining: p.RecoveryCodesRemaining,
		Roles: append([]gen.Role{}, p.Roles...), Identifiers: make([]gen.Identifier, 0, len(p.Identifiers)),
	}
	for _, id := range p.Identifiers {
		masked := id.Masked
		out.Identifiers = append(out.Identifiers, gen.Identifier{Type: id.Type, Masked: &masked, Verified: id.Verified, VerifiedAt: id.VerifiedAt})
	}
	return out
}

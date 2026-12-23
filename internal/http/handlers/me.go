package handlers

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/session"
	"github.com/arafat-hasan/auth1/internal/http/clientip"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/bearer"
	"github.com/arafat-hasan/auth1/internal/http/middleware/browser"
	"github.com/arafat-hasan/auth1/internal/http/problem"
)

// Me is the signed-in account's own operations (TDD-04 §2), app.Me.
type Me interface {
	Get(ctx context.Context, cur app.CurrentSession) (app.Profile, error)
	Sessions(ctx context.Context, cur app.CurrentSession) ([]app.SessionView, error)
	Update(ctx context.Context, cur app.CurrentSession, cmd app.UpdateProfile) (app.Profile, error)
}

// WithMe mounts m for GET and PATCH /v1/me and GET /v1/me/sessions. Without it they answer 501.
func (a *API) WithMe(m Me) { a.me = m }

// MySessions revokes the account's own sessions (TDD-04 §2), app.MySessions.
type MySessions interface {
	RevokeOne(ctx context.Context, cur app.CurrentSession, id uuid.UUID, meta app.RequestMeta) error
	RevokeOthers(ctx context.Context, cur app.CurrentSession, meta app.RequestMeta) (int, error)
	SignOut(ctx context.Context, cmd app.SignOutCommand) error
}

// WithMySessions mounts m for DELETE /v1/me/sessions, DELETE /v1/me/sessions/{id} and DELETE
// /v1/sessions/current. Without it they answer 501.
func (a *API) WithMySessions(m MySessions) { a.mySessions = m }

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

// requestMeta is the request's Origin and client IP for a bearer use case.
func requestMeta(ctx context.Context) app.RequestMeta {
	return app.RequestMeta{Origin: browser.Origin(ctx), IP: clientip.From(ctx)}
}

// RevokeMySession serves DELETE /v1/me/sessions/{sessionId}.
func (a *API) RevokeMySession(ctx context.Context, req gen.RevokeMySessionRequestObject) (gen.RevokeMySessionResponseObject, error) {
	if a.mySessions == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, err := currentSession(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.mySessions.RevokeOne(ctx, cur, req.SessionId, requestMeta(ctx)); err != nil {
		return nil, err
	}
	return gen.RevokeMySession204Response{}, nil
}

// SignOutOtherSessions serves DELETE /v1/me/sessions.
func (a *API) SignOutOtherSessions(ctx context.Context, _ gen.SignOutOtherSessionsRequestObject) (gen.SignOutOtherSessionsResponseObject, error) {
	if a.mySessions == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, err := currentSession(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := a.mySessions.RevokeOthers(ctx, cur, requestMeta(ctx)); err != nil {
		return nil, err
	}
	return gen.SignOutOtherSessions204Response{}, nil
}

// SignOut serves DELETE /v1/sessions/current: the access token's session when the bearer
// middleware resolved one, else the refresh cookie's. A request that carried the cookie has it
// cleared on a 204 and on a refusal that retrying cannot change (a 4xx other than 429), but not on
// a 503 or 429: there the session may still be live, and the client keeps the cookie to retry.
func (a *API) SignOut(ctx context.Context, _ gen.SignOutRequestObject) (gen.SignOutResponseObject, error) {
	if a.mySessions == nil {
		return nil, gen.ErrNotImplemented
	}
	cmd := app.SignOutCommand{Meta: requestMeta(ctx)}
	if cur, err := currentSession(ctx); err == nil {
		cmd.Current = &cur
	}
	cookie, byCookie := browser.RefreshCookie(ctx)
	if byCookie {
		cmd.Cookie = session.Secret(cookie)
	}
	err := a.mySessions.SignOut(ctx, cmd)
	if !byCookie {
		if err != nil {
			return nil, err
		}
		return gen.SignOut204Response{}, nil
	}
	cleared := a.refreshCookie("", 0)
	if err != nil {
		if !final(err) {
			return nil, err
		}
		return nil, problem.WithSetCookie(err, cleared)
	}
	return gen.SignOut204Response{Headers: gen.SignOut204ResponseHeaders{SetCookie: &cleared}}, nil
}

// final reports whether err refuses for good: a domain error answered 4xx, but not 429. A store
// failure, any other error and a rate limit may pass on a retry.
func final(err error) bool {
	var de *domain.Error
	if !errors.As(err, &de) {
		return false
	}
	status, ok := problem.Status(de.Code)
	return ok && status >= 400 && status < 500 && status != http.StatusTooManyRequests
}

// The contract's bounds on MeUpdate.
const (
	maxDisplayName   = 100
	invalidMeRequest = "The request is not a valid profile change."
)

// validDisplayName reports whether s has a length the contract allows, in code points.
func validDisplayName(s string) bool {
	n := utf8.RuneCountInString(s)
	return n >= 1 && n <= maxDisplayName
}

var localePattern = regexp.MustCompile(`^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$`)

// UpdateMe serves PATCH /v1/me. The body must name at least one field, each within the contract;
// whether the locale is allowed is the use case's check.
func (a *API) UpdateMe(ctx context.Context, req gen.UpdateMeRequestObject) (gen.UpdateMeResponseObject, error) {
	if a.me == nil {
		return nil, gen.ErrNotImplemented
	}
	cur, err := currentSession(ctx)
	if err != nil {
		return nil, err
	}
	b := req.Body
	if b == nil || (b.DisplayName == nil && b.Locale == nil) {
		return nil, &domain.Error{Code: domain.CodeValidationFailed, Detail: "Give display_name or locale.",
			Fields: []domain.FieldError{{Field: "display_name", Code: domain.FieldRequired}, {Field: "locale", Code: domain.FieldRequired}}}
	}
	var fields []domain.FieldError
	if b.DisplayName != nil {
		if !validDisplayName(*b.DisplayName) {
			fields = append(fields, domain.FieldError{Field: "display_name", Code: domain.FieldNotAllowed})
		}
	}
	if b.Locale != nil && !localePattern.MatchString(*b.Locale) {
		fields = append(fields, domain.FieldError{Field: "locale", Code: domain.FieldUnknown})
	}
	if len(fields) > 0 {
		return nil, &domain.Error{Code: domain.CodeValidationFailed, Detail: invalidMeRequest, Fields: fields}
	}
	p, err := a.me.Update(ctx, cur, app.UpdateProfile{DisplayName: b.DisplayName, Locale: b.Locale, Meta: requestMeta(ctx)})
	if err != nil {
		return nil, err
	}
	return gen.UpdateMe200JSONResponse(meBody(p)), nil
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

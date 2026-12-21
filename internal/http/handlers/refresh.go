package handlers

import (
	"context"
	"errors"
	"net/http"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/session"
	"github.com/arafat-hasan/auth1/internal/http/clientip"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/browser"
	"github.com/arafat-hasan/auth1/internal/http/problem"
)

// Refresh is the refresh the handlers call (TDD-04 §3): app.Refresh.
type Refresh interface {
	Refresh(ctx context.Context, cmd app.RefreshCommand) (app.Refreshed, error)
}

// WithRefresh serves POST /v1/sessions/refresh with r; without it, the operation answers 501.
func (a *API) WithRefresh(r Refresh) { a.refresh = r }

// RefreshSession serves POST /v1/sessions/refresh. The token comes from the refresh cookie,
// which browser.Guard keeps for the handler (a browser client), or from the body's refresh_token
// (a native client); both is 422 VALIDATION_FAILED, neither 401 SESSION_INVALID. A cookie
// request answered SESSION_INVALID also has its cookie cleared (TDD-04 §4.1).
func (a *API) RefreshSession(ctx context.Context, req gen.RefreshSessionRequestObject) (gen.RefreshSessionResponseObject, error) {
	if a.refresh == nil {
		return nil, gen.ErrNotImplemented
	}
	cookie, byCookie := browser.RefreshCookie(ctx)
	var body string
	if req.Body != nil && req.Body.RefreshToken != nil {
		body = *req.Body.RefreshToken
	}
	cmd := app.RefreshCommand{Origin: browser.Origin(ctx), IP: clientip.From(ctx)}
	switch {
	case byCookie && body != "":
		return nil, &domain.Error{Code: domain.CodeValidationFailed, Detail: "Send the refresh token in the cookie or the body, not both.",
			Fields: []domain.FieldError{{Field: "refresh_token", Code: domain.FieldNotAllowed}}}
	case byCookie:
		cmd.Token, cmd.Transport = session.Secret(cookie), app.RefreshByCookie
	case body != "":
		cmd.Token, cmd.Transport = session.Secret(body), app.RefreshByBody
	default:
		return nil, &domain.Error{Code: domain.CodeSessionInvalid, Detail: "No refresh token was sent."}
	}
	out, err := a.refresh.Refresh(ctx, cmd)
	if err != nil {
		var de *domain.Error
		if byCookie && errors.As(err, &de) && de.Code == domain.CodeSessionInvalid {
			return nil, problem.WithSetCookie(err, a.refreshCookie("", 0))
		}
		return nil, err
	}
	t := signInTokens{body: gen.TokenResponse{
		AccessToken: out.Access.Token, TokenType: gen.TokenResponseTokenTypeBearer, ExpiresIn: int(out.ExpiresIn.Seconds()),
		SessionId: out.SessionID, AccountStatus: gen.SessionStatus(out.Status), StatusUntil: out.StatusUntil,
	}}
	if out.BodyTransport {
		refresh := string(out.Refresh)
		t.body.RefreshToken = &refresh
	} else {
		t.cookies = []string{a.refreshCookie(string(out.Refresh), max(int(out.RefreshMaxAge.Seconds()), 1))}
	}
	return t, nil
}

// refreshCookie is the Set-Cookie value of the refresh cookie (TDD-04 §4.1); maxAge 0 clears it.
func (a *API) refreshCookie(value string, maxAge int) string {
	c := &http.Cookie{Name: browser.CookieName, Value: value, Path: a.basePath + "/v1/sessions", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
	if maxAge == 0 {
		c.MaxAge = -1 // net/http writes Max-Age=0 for a negative MaxAge
	}
	return c.String()
}

// VisitRefreshSessionResponse writes the answer.
func (t signInTokens) VisitRefreshSessionResponse(w http.ResponseWriter) error {
	return writeJSON(w, http.StatusOK, t.body, t.cookies)
}

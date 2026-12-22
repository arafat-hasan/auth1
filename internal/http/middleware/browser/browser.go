package browser

import (
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/problem"
)

// CookieName is the refresh token's cookie (TDD-04 §4.1).
const CookieName = "__Secure-auth1_rt"

// The preflight answer's headers (TDD-04 §4.2).
const (
	allowMethods = "GET, POST, PUT, PATCH, DELETE"
	allowHeaders = "Content-Type, Authorization, Idempotency-Key"
	maxAge       = "600"
)

// Options configure the middleware.
type Options struct {
	// Origins are the allowed origins: the union of the clients' origins, each exactly a scheme
	// and host as config.Validate checks. Empty when no client is a browser client.
	Origins []string
	// Match finds the operation a request is for before dispatch (gen.Match).
	Match func(*http.Request) (string, gen.Operation, bool)
	// Problems writes the refusals.
	Problems *problem.Writer
}

// Browser is the CORS and Guard middleware of TDD-04 §4.2.
type Browser struct {
	origins  []string
	match    func(*http.Request) (string, gen.Operation, bool)
	problems *problem.Writer
}

// New returns the middleware, or an error for a missing Match or Problems, or a wildcard origin.
func New(o Options) (*Browser, error) {
	switch {
	case o.Match == nil:
		return nil, errors.New("browser: no Match")
	case o.Problems == nil:
		return nil, errors.New("browser: no Problems")
	}
	for _, origin := range o.Origins {
		if origin == "" || strings.Contains(origin, "*") {
			return nil, fmt.Errorf("browser: origin %q is not an exact origin", origin)
		}
	}
	return &Browser{origins: slices.Clone(o.Origins), match: o.Match, problems: o.Problems}, nil
}

// allowed reports whether origin is exactly one of the allowed origins.
func (b *Browser) allowed(origin string) bool {
	return origin != "" && slices.Contains(b.origins, origin)
}

// CORS sets Vary: Origin on every answer and, for an allowed Origin, Access-Control-Allow-Origin
// (the origin itself, never *) and Access-Control-Allow-Credentials, so a browser can read every
// answer, refusals and 429s included. It answers a preflight itself with 204, with the allowed
// methods, headers and max age when the origin is allowed and no Access-Control-* header
// otherwise. Install it first in the API middleware.
func (b *Browser) CORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		ok := b.allowed(origin)
		if ok {
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Credentials", "true")
		}
		if r.Method == http.MethodOptions && origin != "" && r.Header.Get("Access-Control-Request-Method") != "" {
			if ok {
				h.Set("Access-Control-Allow-Methods", allowMethods)
				h.Set("Access-Control-Allow-Headers", allowHeaders)
				h.Set("Access-Control-Max-Age", maxAge)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type (
	cookieKey struct{}
	originKey struct{}
)

// Cookie is the Set-Cookie value of the refresh cookie (TDD-04 §4.1): HttpOnly, Secure,
// SameSite=Strict, host-only, scoped to the session endpoints below basePath; maxAge 0 clears it.
func Cookie(basePath, value string, maxAge int) string {
	c := &http.Cookie{Name: CookieName, Value: value, Path: basePath + "/v1/sessions", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
	if maxAge == 0 {
		c.MaxAge = -1 // net/http writes Max-Age=0 for a negative MaxAge
	}
	return c.String()
}

// Origin returns the request's Origin header from a request that passed Guard, empty when it
// carried none: the use cases that know the client check it against the client's own origins.
func Origin(ctx context.Context) string {
	v, _ := ctx.Value(originKey{}).(string)
	return v
}

// RefreshCookie returns the refresh cookie's value from a request that passed Guard, and false
// when it carried none.
func RefreshCookie(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(cookieKey{}).(string)
	return v, ok
}

// unsafe reports whether method changes state.
func unsafe(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// Guard applies TDD-04 §4.2 to a state-changing request for a browser operation
// (gen.Operation.Browser): one with the refresh cookie and no Origin, or with an Origin that is
// not allowed, is refused with 403 ORIGIN_NOT_ALLOWED; one with a body that is not
// application/json with 422 VALIDATION_FAILED. A request with neither cookie nor Origin (a
// native client) passes; safe methods, service operations and unknown routes are not checked.
// The client's own origins are checked by the use case that knows the client. It keeps the
// refresh cookie for RefreshCookie and the Origin for Origin.
func (b *Browser) Guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(CookieName)
		hasCookie := err == nil
		if unsafe(r.Method) {
			if _, op, ok := b.match(r); ok && op.Browser {
				if err := b.check(r, hasCookie); err != nil {
					b.problems.Write(w, r, err)
					return
				}
			}
		}
		ctx := r.Context()
		if hasCookie {
			ctx = context.WithValue(ctx, cookieKey{}, c.Value)
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			ctx = context.WithValue(ctx, originKey{}, origin)
		}
		r = r.WithContext(ctx)
		next.ServeHTTP(w, r)
	})
}

// check is Guard's decision for a state-changing browser request.
func (b *Browser) check(r *http.Request, hasCookie bool) error {
	origin := r.Header.Get("Origin")
	if (hasCookie && origin == "") || (origin != "" && !b.allowed(origin)) {
		return &domain.Error{Code: domain.CodeOriginNotAllowed, Detail: "The request's origin is not allowed."}
	}
	if r.ContentLength != 0 {
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/json" {
			return &domain.Error{Code: domain.CodeValidationFailed, Detail: "The request body must be application/json."}
		}
	}
	return nil
}

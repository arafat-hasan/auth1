package bearer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/app/tokens"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/browser"
	"github.com/arafat-hasan/auth1/internal/http/problem"
	"github.com/arafat-hasan/auth1/internal/http/requestid"
	"github.com/arafat-hasan/auth1/internal/telemetry"
)

// Validator validates a person's access token: *tokens.Validator. Its refusals match
// tokens.ErrInvalid; tokens.ErrKeyUnusable is a server fault.
type Validator interface {
	Validate(token string) (tokens.Claims, error)
}

// Options configure the middleware. Every field but BasePath is required.
type Options struct {
	// BasePath is http.base_path, for the route pattern a refusal logs.
	BasePath string
	// Match finds the operation a request is for (gen.Match on http.base_path).
	Match func(*http.Request) (string, gen.Operation, bool)
	// Tokens validates the access token.
	Tokens Validator
	// Sessions reads the state of the token's session and account (TDD-04 §1), as introspection
	// does.
	Sessions app.IntrospectionStore
	// Problems writes the refusals.
	Problems *problem.Writer
	// Logger logs each refusal with the request id, route pattern and decision only.
	Logger *slog.Logger
}

// Middleware authenticates the person behind each bearer operation (TDD-04 §1).
type Middleware struct{ o Options }

// New returns the middleware, refusing options without a dependency.
func New(o Options) (*Middleware, error) {
	var missing []string
	for name, absent := range map[string]bool{
		"Match": o.Match == nil, "Tokens": o.Tokens == nil, "Sessions": o.Sessions == nil,
		"Problems": o.Problems == nil, "Logger": o.Logger == nil,
	} {
		if absent {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return nil, fmt.Errorf("bearer: missing %s", strings.Join(missing, ", "))
	}
	return &Middleware{o: o}, nil
}

// The decisions a refusal logs.
const (
	decisionMissing     = "missing"     // no Authorization on an operation that needs it
	decisionInvalid     = "invalid"     // the header or the token is refused
	decisionSession     = "session"     // app.TokenSession refuses the token's session
	decisionRestricted  = "restricted"  // a restricted token on an operation that does not accept one
	decisionUnavailable = "unavailable" // the key cannot verify or the session cannot be read
)

// The WWW-Authenticate values of a 401 (RFC 6750 §3).
const (
	challengeMissing = "Bearer"
	challengeInvalid = `Bearer error="invalid_token"`
)

const (
	missingDetail    = "No access token was sent."
	invalidDetail    = "The access token is invalid."
	restrictedDetail = "Not available to a suspended or banned account."
)

// errUnavailable answers a token that cannot be checked: a store failure, an exhausted pool (R-5)
// or an unusable key.
var errUnavailable = &domain.Error{Code: domain.CodeUnavailable, Detail: "The access token cannot be checked now.",
	RetryAfter: time.Second}

// Handler checks a bearer operation's access token before next runs, and passes every other
// request through untouched. On an operation that also accepts the refresh cookie (signOut), a
// request without Authorization, or whose token is refused as invalid or its session's, passes
// without a principal when it carries the cookie, so its handler acts on the cookie: an expired
// access token does not stop a browser's sign-out.
func (m *Middleware) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, op, ok := m.o.Match(r)
		if !ok || !op.IsBearer() {
			next.ServeHTTP(w, r)
			return
		}
		takesCookie := slices.Contains(op.Security, gen.SchemeRefreshCookie)
		_, cerr := r.Cookie(browser.CookieName)
		values := r.Header.Values("Authorization")
		if len(values) == 0 {
			if takesCookie {
				next.ServeHTTP(w, r)
				return
			}
			m.refuse(w, r, op, decisionMissing, challengeMissing, &domain.Error{Code: domain.CodeTokenInvalid, Detail: missingDetail})
			return
		}
		p, decision, err := m.authenticate(r.Context(), values)
		if err == nil && p.Restricted && !op.Restricted {
			decision, err = decisionRestricted, &domain.Error{Code: domain.CodeAccountRestricted, Detail: restrictedDetail}
		}
		if err != nil && takesCookie && cerr == nil && (decision == decisionInvalid || decision == decisionSession) {
			m.log(r, op, "bearer token refused, refresh cookie used", decision)
			next.ServeHTTP(w, r)
			return
		}
		if err != nil {
			challenge := ""
			if decision == decisionInvalid || decision == decisionSession {
				challenge = challengeInvalid
			}
			m.refuse(w, r, op, decision, challenge, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(With(r.Context(), p)))
	})
}

// authenticate returns the principal of the Authorization values, or the decision and error
// refusing them.
func (m *Middleware) authenticate(ctx context.Context, values []string) (Principal, string, error) {
	invalid := &domain.Error{Code: domain.CodeTokenInvalid, Detail: invalidDetail}
	if len(values) != 1 {
		return Principal{}, decisionInvalid, invalid
	}
	scheme, token, _ := strings.Cut(values[0], " ")
	if !strings.EqualFold(scheme, "Bearer") || token == "" {
		return Principal{}, decisionInvalid, invalid
	}
	c, err := m.o.Tokens.Validate(token)
	switch {
	case errors.Is(err, tokens.ErrInvalid):
		return Principal{}, decisionInvalid, invalid
	case err != nil:
		m.o.Logger.LogAttrs(ctx, slog.LevelError, "access token not checked", telemetry.RequestID(requestid.From(ctx)), telemetry.Err(err))
		return Principal{}, decisionUnavailable, errUnavailable
	}
	st, found, err := m.o.Sessions.IntrospectSession(ctx, c.SessionID)
	if err != nil {
		m.o.Logger.LogAttrs(ctx, slog.LevelError, "session state not read", telemetry.RequestID(requestid.From(ctx)), telemetry.Err(err))
		return Principal{}, decisionUnavailable, errUnavailable
	}
	if app.TokenSession(st, found, c.Subject, c.ClientID) != "" {
		return Principal{}, decisionSession, invalid
	}
	// A full token of an account suspended or banned since it was issued is restricted from now
	// on: the status read here is current, the token's audience is not (SDD §8.1).
	restricted := c.Restricted || account.SensitiveOperation(st.Status) == account.SensitiveRestricted
	return Principal{AccountID: c.Subject, SessionID: c.SessionID, ClientID: c.ClientID, Restricted: restricted}, "", nil
}

// refuse logs the refusal and writes err, with challenge as WWW-Authenticate when set. It never
// clears the refresh cookie: a refusal that reaches here on signOut either came without the cookie
// or could not check the token (503), after which the client keeps the cookie to retry.
func (m *Middleware) refuse(w http.ResponseWriter, r *http.Request, op gen.Operation, decision, challenge string, err error) {
	m.log(r, op, "bearer request refused", decision)
	if challenge != "" {
		w.Header().Set("WWW-Authenticate", challenge)
	}
	m.o.Problems.Write(w, r, err)
}

// log logs a refusal, or a token given way to the cookie, with the request id, route pattern and
// decision only (G-6).
func (m *Middleware) log(r *http.Request, op gen.Operation, msg, decision string) {
	ctx := r.Context()
	m.o.Logger.LogAttrs(ctx, slog.LevelInfo, msg, telemetry.RequestID(requestid.From(ctx)),
		slog.String("route", m.o.BasePath+op.Path), slog.String("decision", decision))
}

// Principal is the person calling a bearer operation, from a validated access token whose session
// is live. It prints and logs without its ids.
type Principal struct {
	AccountID  uuid.UUID // sub
	SessionID  uuid.UUID // sid
	ClientID   string    // client_id
	Restricted bool      // a restricted token, or an account suspended or banned now
}

const principalText = "bearer principal"

// String implements fmt.Stringer without the ids.
func (Principal) String() string { return principalText }

// GoString implements fmt.GoStringer without the ids.
func (Principal) GoString() string { return principalText }

// Format implements fmt.Formatter without the ids, for every verb.
func (Principal) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, principalText) }

// LogValue implements slog.LogValuer without the ids.
func (Principal) LogValue() slog.Value { return slog.StringValue(principalText) }

type ctxKey struct{}

// From returns the principal Handler put in ctx; false outside a bearer operation, or for signOut
// called with the refresh cookie alone.
func From(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(Principal)
	return p, ok
}

// With returns ctx carrying p, as Handler does; for handler tests.
func With(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

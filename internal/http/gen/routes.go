package gen

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/http/problem"
)

// ErrNotImplemented is returned by an operation that has no handler yet; it answers 501.
var ErrNotImplemented = errors.New("not implemented")

var _ StrictServerInterface = Stub{}

// Routes returns the registration of every operation of api/openapi.yaml on a Chi router, for
// server.Options.Routes. Requests the generated code cannot bind answer 422 VALIDATION_FAILED,
// or 413 when the body is over the limit (pw.WriteBindError), and so does a query string on a
// Form operation (ErrFormQuery) and a body without a field that the contract requires
// (requireFields); ErrNotImplemented answers 501; any other error from si is written by pw.
func Routes(si StrictServerInterface, pw *problem.Writer) func(chi.Router) {
	invalid := pw.WriteBindError
	failed := func(w http.ResponseWriter, r *http.Request, err error) {
		if errors.Is(err, ErrNotImplemented) {
			pw.WriteNotImplemented(w, r)
			return
		}
		pw.Write(w, r, err)
	}
	// The last one runs first.
	h := NewStrictHandlerWithOptions(si, []StrictMiddlewareFunc{requireFields, refuseFormQuery}, StrictHTTPServerOptions{
		RequestErrorHandlerFunc:  invalid,
		ResponseErrorHandlerFunc: failed,
	})
	return func(r chi.Router) {
		HandlerWithOptions(h, ChiServerOptions{BaseRouter: r, ErrorHandlerFunc: invalid})
	}
}

// ErrFormQuery refuses a query string on a Form operation. The generated form binder reads
// r.Form, which merges the URL query into the body, so a credential sent as ?token=… would be
// accepted from the URL, where proxies log it. No Form operation declares a query parameter.
var ErrFormQuery = &domain.Error{Code: domain.CodeValidationFailed,
	Detail: "This operation takes its parameters in the form body, not the query string."}

// refuseFormQuery is the strict middleware answering ErrFormQuery for a Form operation with a
// query string, before its handler runs.
func refuseFormQuery(f StrictHandlerFunc, operationID string) StrictHandlerFunc {
	op, ok := Operations[strings.ToLower(operationID[:1])+operationID[1:]]
	if !ok || !op.Form {
		return f
	}
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
		if r.URL.RawQuery != "" {
			return nil, ErrFormQuery
		}
		return f(ctx, w, r, request)
	}
}

// The security schemes of service operations, as api/openapi.yaml names them.
const (
	SchemeWorkload     = "workload"
	SchemeServiceToken = "serviceToken"
)

// The security schemes of person-facing operations, as api/openapi.yaml names them.
const (
	SchemeBearer        = "bearer"
	SchemeRefreshCookie = "refreshCookie"
)

// IsBearer reports whether op accepts the bearer scheme: an access token issued to a person.
func (op Operation) IsBearer() bool {
	return slices.Contains(op.Security, SchemeBearer)
}

// IsService reports whether op is a service operation: one whose security is workload or
// serviceToken.
func (op Operation) IsService() bool {
	return slices.Contains(op.Security, SchemeWorkload) || slices.Contains(op.Security, SchemeServiceToken)
}

// Match returns a function finding, before dispatch, the operation a request is for among those
// mounted under basePath: its id and route metadata, or ok false for none. It asks the Chi router
// handling the request which route pattern the path matches, and keys on that pattern, never on
// the request path itself, so it works in middleware installed with Use.
func Match(basePath string) func(*http.Request) (id string, op Operation, ok bool) {
	byRoute := make(map[string]string, len(Operations))
	for id, op := range Operations {
		byRoute[op.Method+" "+basePath+op.Path] = id
	}
	return func(r *http.Request) (string, Operation, bool) {
		rctx := chi.RouteContext(r.Context())
		if rctx == nil || rctx.Routes == nil {
			return "", Operation{}, false
		}
		path := r.URL.RawPath
		if path == "" {
			path = r.URL.Path
		}
		id, ok := byRoute[r.Method+" "+rctx.Routes.Find(chi.NewRouteContext(), r.Method, path)]
		if !ok {
			return "", Operation{}, false
		}
		return id, Operations[id], true
	}
}

// ServiceRoute returns a predicate telling, before dispatch, whether a request is for a service
// operation mounted under basePath (Match). L-1 exempts them: their callers share a sidecar's
// address (TDD-07 §8).
func ServiceRoute(basePath string) func(*http.Request) bool {
	match := Match(basePath)
	return func(r *http.Request) bool {
		_, op, ok := match(r)
		return ok && op.IsService()
	}
}

// IdempotentRoute returns a predicate telling, before dispatch, whether a request is for an
// operation mounted under basePath that takes Idempotency-Key (Match; TDD-05 §4).
func IdempotentRoute(basePath string) func(*http.Request) bool {
	match := Match(basePath)
	return func(r *http.Request) bool {
		_, op, ok := match(r)
		return ok && op.Idempotent
	}
}

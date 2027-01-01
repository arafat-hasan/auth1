package idempotency

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/http/middleware/caller"
	"github.com/arafat-hasan/auth1/internal/http/problem"
)

// header is the request header carrying the key.
const header = "Idempotency-Key"

// maxKeyLen is the contract's maxLength for the key.
const maxKeyLen = 255

const (
	keyDetail    = "Idempotency-Key must be one value of 1 to 255 visible ASCII characters."
	bodyDetail   = "The request body is not valid JSON."
	unreadDetail = "The request body could not be read."
)

// Options configures the middleware.
type Options struct {
	// Match tells, before dispatch, whether a request is for an operation taking the key
	// (gen.IdempotentRoute).
	Match func(*http.Request) bool
	// Problems renders refusals.
	Problems *problem.Writer
	// MAC computes the request hash.
	MAC app.RequestMAC
	// Caller returns the request's service caller; nil means caller.From.
	Caller func(context.Context) (caller.Caller, bool)
}

// New returns the Idempotency-Key middleware; it refuses Options without Match, Problems or MAC.
// Install it after caller.Resolver and below middleware.BodyLimit. A request Match refuses passes
// untouched. For one it matches, in this order:
//   - anything but exactly one key of 1 to 255 characters in \x21-\x7E answers 422 VALIDATION_FAILED;
//   - with no caller (a wiring fault) the answer is 503;
//   - a body over the limit answers 413, one that cannot be read (the client went away) 422, and
//     a non-empty body that is not I-JSON 422;
//   - otherwise the handler runs with the body intact and the app.IdempotencyRequest in its
//     context (From).
func New(o Options) (func(http.Handler) http.Handler, error) {
	if o.Match == nil || o.Problems == nil || o.MAC == nil {
		return nil, errors.New("idempotency: the middleware needs Match, Problems and MAC")
	}
	callerOf := o.Caller
	if callerOf == nil {
		callerOf = caller.From
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !o.Match(r) {
				next.ServeHTTP(w, r)
				return
			}
			key, ok := keyOf(r.Header)
			if !ok {
				o.Problems.Write(w, r, &domain.Error{Code: domain.CodeValidationFailed, Detail: keyDetail})
				return
			}
			c, ok := callerOf(r.Context())
			if !ok {
				o.Problems.Write(w, r, errors.New("idempotency: no service caller on an idempotent operation"))
				return
			}
			body, err := io.ReadAll(r.Body)
			if me := (*http.MaxBytesError)(nil); errors.As(err, &me) {
				o.Problems.Write(w, r, err) // 413
				return
			}
			if err != nil {
				o.Problems.Write(w, r, &domain.Error{Code: domain.CodeValidationFailed, Detail: unreadDetail})
				return
			}
			hash, err := RequestHash(o.MAC, r.Method, r.URL.EscapedPath(), body)
			if err != nil {
				o.Problems.Write(w, r, &domain.Error{Code: domain.CodeValidationFailed, Detail: bodyDetail})
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			req := app.IdempotencyRequest{Caller: string(c.Kind) + ":" + c.ID, Key: key, Hash: hash}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, req)))
		})
	}, nil
}

// keyOf returns the request's one valid key, or false.
func keyOf(h http.Header) (string, bool) {
	values := h.Values(header)
	if len(values) != 1 || len(values[0]) == 0 || len(values[0]) > maxKeyLen {
		return "", false
	}
	for i := range len(values[0]) {
		if b := values[0][i]; b < 0x21 || b > 0x7e {
			return "", false
		}
	}
	return values[0], true
}

type ctxKey struct{}

// From returns the app.IdempotencyRequest the middleware kept in ctx, and false outside an
// operation taking Idempotency-Key.
func From(ctx context.Context) (app.IdempotencyRequest, bool) {
	r, ok := ctx.Value(ctxKey{}).(app.IdempotencyRequest)
	return r, ok
}

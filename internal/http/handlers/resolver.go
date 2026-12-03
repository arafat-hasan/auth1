package handlers

import (
	"context"
	"regexp"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/http/gen"
	"github.com/arafat-hasan/auth1/internal/http/middleware/caller"
)

// Resolver is the delivery resolver hook (TDD-06 §6), app.Resolver.
type Resolver interface {
	Hook(ctx context.Context, req app.HookRequest) (app.Resolution, error)
}

// WithResolver returns a with r serving POST /v1/hooks/delivery/resolve, counting each answered
// call in requests (auth1_resolver_requests_total) by its result; a nil requests counts nothing.
// Without it the operation answers 501.
func (a *API) WithResolver(r Resolver, requests metric.Int64Counter) *API {
	if requests == nil {
		requests = noop.Int64Counter{}
	}
	a.resolver, a.resolverRequests = r, requests
	return a
}

// The contract's bounds on ResolveRequest.references.
const (
	minReferences = 1
	maxReferences = 10
)

// referencePattern is the contract's Reference pattern.
var referencePattern = regexp.MustCompile(`^auth1:(identifier|challenge-target|secret|link|display-name):[0-9a-f-]{36}$`)

// errNoCaller refuses a call that reached the hook without a resolved service caller.
var errNoCaller = &domain.Error{Code: domain.CodeTokenInvalid, Detail: "No valid service credential."}

// noStore is the resolver's Cache-Control: values must not be kept.
var noStore = "no-store"

// ResolveDeliveryReferences serves POST /v1/hooks/delivery/resolve. The caller middleware has
// already checked delivery:resolve. A request outside the contract is 422 and not counted; a
// failure goes to the problem writer (503 for UNAVAILABLE) and is not counted.
func (a *API) ResolveDeliveryReferences(ctx context.Context, req gen.ResolveDeliveryReferencesRequestObject) (gen.ResolveDeliveryReferencesResponseObject, error) {
	if a.resolver == nil {
		return a.Stub.ResolveDeliveryReferences(ctx, req)
	}
	if err := checkResolveRequest(req.Body); err != nil {
		return nil, err
	}
	c, ok := caller.From(ctx)
	if !ok {
		// The caller middleware resolves every service operation; without it, resolve nothing.
		return nil, errNoCaller
	}
	res, err := a.resolver.Hook(ctx, app.HookRequest{
		RequestID: req.Body.RequestId, Type: req.Body.Type, References: req.Body.References,
		CallerID: c.ID, OnBehalf: c.Actor,
	})
	if err != nil {
		return nil, err
	}
	a.resolverRequests.Add(ctx, 1, metric.WithAttributes(attribute.String("result", string(res.Result))))
	values := res.Values
	if values == nil {
		values = map[string]string{}
	}
	return gen.ResolveDeliveryReferences200JSONResponse{
		Body:    gen.ResolveResponse{Values: values},
		Headers: gen.ResolveDeliveryReferences200ResponseHeaders{CacheControl: &noStore},
	}, nil
}

// checkResolveRequest refuses a body the contract's ResolveRequest does not allow.
func checkResolveRequest(b *gen.ResolveRequest) error {
	if b == nil {
		b = &gen.ResolveRequest{}
	}
	var fields []domain.FieldError
	if b.RequestId == "" {
		fields = append(fields, domain.FieldError{Field: "request_id", Code: domain.FieldRequired})
	}
	if b.Type == "" {
		fields = append(fields, domain.FieldError{Field: "type", Code: domain.FieldRequired})
	}
	switch n := len(b.References); {
	case n < minReferences:
		fields = append(fields, domain.FieldError{Field: "references", Code: domain.FieldRequired})
	case n > maxReferences:
		fields = append(fields, domain.FieldError{Field: "references", Code: domain.FieldNotAllowed})
	default:
		for _, ref := range b.References {
			if !referencePattern.MatchString(ref) {
				fields = append(fields, domain.FieldError{Field: "references", Code: domain.FieldNotAllowed})
				break
			}
		}
	}
	if len(fields) == 0 {
		return nil
	}
	return &domain.Error{Code: domain.CodeValidationFailed, Detail: "The request is not a valid resolve request.", Fields: fields}
}

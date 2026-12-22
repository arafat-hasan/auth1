package handlers

import (
	"context"
	"strconv"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/http/gen"
)

// Introspection is token introspection (TDD-04 §6), app.Introspection.
type Introspection interface {
	Introspect(ctx context.Context, c app.ServiceCaller, token string) (app.Introspected, error)
}

// WithIntrospection returns a with i serving POST /v1/introspect, counting each 200 answer in count
// (auth1_introspections_total) by caller and active; a nil count counts nothing. Without it the
// operation answers 501.
func (a *API) WithIntrospection(i Introspection, count metric.Int64Counter) *API {
	if count == nil {
		count = noop.Int64Counter{}
	}
	a.introspection, a.introspections = i, count
	return a
}

// errTokenTypeHint refuses a token_type_hint the contract does not allow.
var errTokenTypeHint = &domain.Error{Code: domain.CodeValidationFailed, Detail: "Only access tokens are introspected.",
	Fields: []domain.FieldError{{Field: "token_type_hint", Code: domain.FieldNotAllowed}}}

// errNoToken refuses a request without a token: the binder does not enforce required, and a JSON
// body binds nothing, so without this a caller sending the wrong body would read every token as
// inactive.
var errNoToken = &domain.Error{Code: domain.CodeValidationFailed, Detail: "A token is required.",
	Fields: []domain.FieldError{{Field: "token", Code: domain.FieldRequired}}}

// IntrospectToken serves POST /v1/introspect. The caller middleware has already checked
// tokens:introspect. Every answer it gives is 200 with Cache-Control: no-store; an inactive one is
// exactly {"active":false}, whatever the reason. A missing or empty token or a token_type_hint
// other than access_token is 422, and a failure goes to the problem writer (503 for UNAVAILABLE);
// neither is counted.
func (a *API) IntrospectToken(ctx context.Context, req gen.IntrospectTokenRequestObject) (gen.IntrospectTokenResponseObject, error) {
	if a.introspection == nil {
		return a.Stub.IntrospectToken(ctx, req)
	}
	b := req.Body
	if b == nil {
		b = &gen.IntrospectionRequest{}
	}
	if b.Token == "" {
		return nil, errNoToken
	}
	if b.TokenTypeHint != nil && *b.TokenTypeHint != gen.IntrospectionRequestTokenTypeHintAccessToken {
		return nil, errTokenTypeHint
	}
	c, err := serviceCaller(ctx)
	if err != nil {
		return nil, err
	}
	res, err := a.introspection.Introspect(ctx, c, b.Token)
	if err != nil {
		return nil, err
	}
	a.introspections.Add(ctx, 1, metric.WithAttributes(
		attribute.String("caller", c.ID), attribute.String("active", strconv.FormatBool(res.IsActive()))))
	return gen.IntrospectToken200JSONResponse{
		Body:    introspection(res),
		Headers: gen.IntrospectToken200ResponseHeaders{CacheControl: &noStore},
	}, nil
}

// introspection is the contract's body for res: active false alone, or exactly the fields of
// TDD-04 §6 step 5.
func introspection(res app.Introspected) gen.Introspection {
	if !res.IsActive() {
		return gen.Introspection{Active: false}
	}
	cl := res.Active.Claims
	roles := append([]gen.Role{}, cl.Roles...)
	amr := make([]gen.IntrospectionAmr, len(cl.AMR))
	for i, m := range cl.AMR {
		amr[i] = gen.IntrospectionAmr(m)
	}
	status := gen.SessionStatus(res.Active.Status)
	exp, iat, jti := int(cl.ExpiresAt.Unix()), int(cl.IssuedAt.Unix()), cl.ID.String()
	return gen.Introspection{
		Active: true, Sub: &cl.Subject, Aud: &cl.Audience, Sid: &cl.SessionID, ClientId: &cl.ClientID,
		Roles: &roles, Status: &status, Amr: &amr, Exp: &exp, Iat: &iat, Jti: &jti,
	}
}

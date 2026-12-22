package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

// IntrospectionDeps are the dependencies of Introspection.
type IntrospectionDeps struct {
	Tokens AccessTokens       // steps 1–2: tokens.Validator
	Store  IntrospectionStore // step 3: postgres.Sessions
	Logger *slog.Logger
}

// Introspection answers POST /v1/introspect (TDD-04 §6, SDD D-12). It reads in one statement,
// opens no transaction and writes nothing: the handler counts each call, and no audit row is
// written.
type Introspection struct {
	d IntrospectionDeps
}

// Introspected is an introspection's answer. When Active is false it carries nothing else.
type Introspected struct {
	Active bool
	Claims AccessClaims   // the token's own claims
	Status account.Status // the account's status now, which may differ from the token's
}

// NewIntrospection returns the use case, or an error naming a missing dependency.
func NewIntrospection(d IntrospectionDeps) (*Introspection, error) {
	var missing []string
	for _, m := range []struct {
		name string
		nil  bool
	}{{"tokens", d.Tokens == nil}, {"store", d.Store == nil}, {"logger", d.Logger == nil}} {
		if m.nil {
			missing = append(missing, m.name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("introspection: missing %s", strings.Join(missing, ", "))
	}
	return &Introspection{d: d}, nil
}

// errIntrospectionUnavailable answers a store failure or a key that cannot verify: an outage is
// not a revocation, so it is never an inactive answer.
var errIntrospectionUnavailable = &domain.Error{Code: domain.CodeUnavailable,
	Detail: "The service is temporarily unavailable."}

// Introspect answers token for caller c. A token that fails TDD-04 §6 steps 1–2, a session that is
// unknown, revoked or expired or is not the token's account and client, and an account with no
// tokens (pending, deleted) answer Introspected{}; otherwise the token's claims with the account's
// status now. The error is UNAVAILABLE, for a store failure or a published key that cannot verify.
// Logs carry a fixed reason and the caller, never the token or a claim.
func (i *Introspection) Introspect(ctx context.Context, c ServiceCaller, token string) (Introspected, error) {
	claims, err := i.d.Tokens.ValidateAccess(token)
	switch {
	case errors.Is(err, ErrSigningKeyUnusable):
		i.d.Logger.LogAttrs(ctx, slog.LevelError, "introspection: published key unusable", slog.String("error", err.Error()))
		return Introspected{}, errIntrospectionUnavailable
	case err != nil:
		return i.inactive(ctx, c, "token")
	}
	s, found, err := i.d.Store.IntrospectSession(ctx, claims.SessionID)
	switch {
	case err != nil:
		i.d.Logger.LogAttrs(ctx, slog.LevelError, "introspection: store failed", slog.String("error", err.Error()))
		return Introspected{}, errIntrospectionUnavailable
	case !found:
		return i.inactive(ctx, c, "session_unknown")
	case !s.Live:
		return i.inactive(ctx, c, "session_not_live")
	case s.AccountID != claims.Subject || s.ClientID != claims.ClientID:
		return i.inactive(ctx, c, "session_mismatch")
	case account.Introspection(s.Status) != account.IntrospectionActive:
		return i.inactive(ctx, c, "account_status")
	}
	return Introspected{Active: true, Claims: claims, Status: s.Status}, nil
}

// inactive logs why the answer is inactive, at Debug, and returns it.
func (i *Introspection) inactive(ctx context.Context, c ServiceCaller, reason string) (Introspected, error) {
	i.d.Logger.LogAttrs(ctx, slog.LevelDebug, "introspection inactive",
		slog.String("reason", reason), slog.String("caller", c.ID))
	return Introspected{}, nil
}

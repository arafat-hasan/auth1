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
	Tokens  AccessTokens       // steps 1–2: tokens.Validator
	Store   IntrospectionStore // step 3: postgres.Sessions
	Clients []string           // the configured clients' ids: a token of any other is inactive
	Logger  *slog.Logger
}

// Introspection answers POST /v1/introspect (TDD-04 §6, SDD D-12). It reads in one statement,
// opens no transaction and writes nothing: the handler counts each answer, and no audit row is
// written.
type Introspection struct {
	d       IntrospectionDeps
	clients map[string]bool
}

// Introspected is an introspection's answer: Active is nil for an inactive token, which carries
// nothing else, so the zero value is inactive and an active answer always has its claims.
type Introspected struct {
	Active *ActiveToken
}

// IsActive reports whether the token is active.
func (r Introspected) IsActive() bool { return r.Active != nil }

// ActiveToken is what an active answer carries (TDD-04 §6 step 5).
type ActiveToken struct {
	Claims AccessClaims   // the token's own claims
	Status account.Status // the account's status now, which may differ from the token's
}

// NewIntrospection returns the use case, or an error naming a missing dependency.
func NewIntrospection(d IntrospectionDeps) (*Introspection, error) {
	var missing []string
	for _, m := range []struct {
		name string
		nil  bool
	}{{"tokens", d.Tokens == nil}, {"store", d.Store == nil}, {"clients", len(d.Clients) == 0}, {"logger", d.Logger == nil}} {
		if m.nil {
			missing = append(missing, m.name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("introspection: missing %s", strings.Join(missing, ", "))
	}
	clients := make(map[string]bool, len(d.Clients))
	for _, id := range d.Clients {
		clients[id] = true
	}
	return &Introspection{d: d, clients: clients}, nil
}

// errIntrospectionUnavailable answers a store failure, a key that cannot verify or a key set not
// known yet: an outage is not a revocation, so it is never an inactive answer.
var errIntrospectionUnavailable = &domain.Error{Code: domain.CodeUnavailable,
	Detail: "The service is temporarily unavailable."}

// Introspect answers token for caller c. A token that fails TDD-04 §6 steps 1–2 or is of a client
// no longer configured, a session that is unknown, revoked or expired or is not the token's account
// and client, and an account with no tokens (pending, deleted) answer Introspected{}; otherwise the
// token's claims with the account's status now. The error is UNAVAILABLE, for a store failure, a
// published key that cannot verify, or a published key set not known yet (before the keyring's
// first sync). Logs carry a fixed reason and the caller, never the token or a claim.
func (i *Introspection) Introspect(ctx context.Context, c ServiceCaller, token string) (Introspected, error) {
	claims, err := i.d.Tokens.ValidateAccess(token)
	switch {
	case errors.Is(err, ErrSigningKeyUnusable):
		i.d.Logger.LogAttrs(ctx, slog.LevelError, "introspection: published key unusable",
			slog.String("caller", c.ID), slog.String("error", err.Error()))
		return Introspected{}, errIntrospectionUnavailable
	case errors.Is(err, ErrPublishedKeysUnknown):
		i.d.Logger.LogAttrs(ctx, slog.LevelWarn, "introspection: published keys not known yet",
			slog.String("caller", c.ID))
		return Introspected{}, errIntrospectionUnavailable
	case err != nil:
		return i.inactive(ctx, c, "token")
	case !i.clients[claims.ClientID]:
		return i.inactive(ctx, c, "client_unknown")
	}
	s, found, err := i.d.Store.IntrospectSession(ctx, claims.SessionID)
	switch {
	case err != nil && ctx.Err() != nil:
		// The caller hung up or the request timed out: not a store fault, so not an error log.
		i.d.Logger.LogAttrs(ctx, slog.LevelDebug, "introspection: request ended",
			slog.String("caller", c.ID), slog.String("error", ctx.Err().Error()))
		return Introspected{}, errIntrospectionUnavailable
	case err != nil:
		i.d.Logger.LogAttrs(ctx, slog.LevelError, "introspection: store failed",
			slog.String("caller", c.ID), slog.String("error", err.Error()))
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
	return Introspected{Active: &ActiveToken{Claims: claims, Status: s.Status}}, nil
}

// inactive logs why the answer is inactive, at Debug, and returns it.
func (i *Introspection) inactive(ctx context.Context, c ServiceCaller, reason string) (Introspected, error) {
	i.d.Logger.LogAttrs(ctx, slog.LevelDebug, "introspection inactive",
		slog.String("reason", reason), slog.String("caller", c.ID))
	return Introspected{}, nil
}

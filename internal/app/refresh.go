package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// MaxRefreshReuseGrace is the floor of tokens.refresh_reuse_grace (TDD-08 §3.1).
const MaxRefreshReuseGrace = 60 * time.Second

// The audit actions of a refresh: a session revoked for a reason other than reuse, and reuse.
const (
	auditSessionRevoke = "session.revoke"
	auditRefreshReuse  = "refresh_reuse"
)

// RefreshTransport is how a refresh token came (TDD-04 §4): in the refresh cookie (a browser
// client) or in the body (a native client).
type RefreshTransport int

// The refresh transports.
const (
	RefreshByCookie RefreshTransport = iota + 1
	RefreshByBody
)

// RefreshClient is a configured client as refresh needs it.
type RefreshClient struct {
	ID            string
	Audience      string
	AllowedRoles  []string
	Origins       []string // the client's origins; a cookie refresh must come from one
	BodyTransport bool     // refresh_transport: body (a native client)
}

// RefreshDeps are what Refresh is built from; every field is required.
type RefreshDeps struct {
	UnitOfWork UnitOfWork
	Sessions   Sessions
	Accounts   Accounts
	Access     AccessIssuer
	Audit      AuditWriter
	Metrics    Metrics
	Rand       io.Reader // crypto/rand.Reader outside tests
	Clock      Clock
	Logger     *slog.Logger
}

// missing returns the names of the fields of d that are nil.
func (d RefreshDeps) missing() []string {
	var out []string
	for _, f := range []struct {
		name string
		nil  bool
	}{
		{"UnitOfWork", d.UnitOfWork == nil}, {"Sessions", d.Sessions == nil}, {"Accounts", d.Accounts == nil},
		{"Access", d.Access == nil}, {"Audit", d.Audit == nil}, {"Metrics", d.Metrics == nil}, {"Rand", d.Rand == nil}, {"Clock", d.Clock == nil},
		{"Logger", d.Logger == nil},
	} {
		if f.nil {
			out = append(out, f.name)
		}
	}
	return out
}

// RefreshOptions are the refresh settings from configuration.
type RefreshOptions struct {
	// Clients are the configured clients, by id.
	Clients map[string]RefreshClient
	// Grace is tokens.refresh_reuse_grace: above 0 and at most MaxRefreshReuseGrace.
	Grace time.Duration
	// IdleTTL is tokens.refresh_idle_ttl, above 0.
	IdleTTL time.Duration
}

// RefreshCommand is one refresh. Token is the presented refresh token; Origin the request's
// Origin header, empty when absent; IP the client IP, for the audit.
type RefreshCommand struct {
	Token     session.Secret
	Transport RefreshTransport
	Origin    string
	IP        netip.Addr
}

// Refreshed is a refresh's answer (TDD-04 §1): the access token, and the refresh token the client
// holds from now on. It formats and logs without its tokens.
type Refreshed struct {
	Access        AccessToken
	ExpiresIn     time.Duration
	SessionID     uuid.UUID
	Status        account.Status
	StatusUntil   *time.Time
	Refresh       session.Secret
	RefreshMaxAge time.Duration // until the session's absolute expiry: the cookie's Max-Age
	BodyTransport bool
}

// LogValue implements slog.LogValuer with String, so no handler encodes the fields.
func (r Refreshed) LogValue() slog.Value { return slog.StringValue(r.String()) }

// String describes the refresh without its tokens.
func (r Refreshed) String() string {
	return fmt.Sprintf("app.Refreshed{SessionID: %s, Status: %s, Restricted: %t}", r.SessionID, r.Status, r.Access.Restricted)
}

// GoString is String.
func (r Refreshed) GoString() string { return r.String() }

// Format writes String for every verb.
func (r Refreshed) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, r.String()) }

// Refresh is POST /v1/sessions/refresh (TDD-04 §3): it rotates a refresh token in one
// transaction that locks only the session, and issues full or restricted tokens from the
// account's status at that moment.
type Refresh struct {
	d RefreshDeps
	o RefreshOptions
}

// NewRefresh returns the refresh use case, or an error for a missing dependency or an unusable
// option.
func NewRefresh(d RefreshDeps, o RefreshOptions) (*Refresh, error) {
	if m := d.missing(); len(m) > 0 {
		return nil, fmt.Errorf("refresh: missing %s", strings.Join(m, ", "))
	}
	if o.Grace <= 0 || o.Grace > MaxRefreshReuseGrace {
		return nil, fmt.Errorf("refresh: grace %v is not in (0, %v]", o.Grace, MaxRefreshReuseGrace)
	}
	if o.IdleTTL <= 0 {
		return nil, fmt.Errorf("refresh: idle TTL %v is not above 0", o.IdleTTL)
	}
	o.Clients = maps.Clone(o.Clients)
	return &Refresh{d: d, o: o}, nil
}

func sessionInvalid() error {
	return &domain.Error{Code: domain.CodeSessionInvalid, Detail: "The refresh token is not valid."}
}

func originNotAllowed() error {
	return &domain.Error{Code: domain.CodeOriginNotAllowed, Detail: "The request's origin is not allowed."}
}

// refreshCall is one refresh in progress: what the transaction found and decided.
type refreshCall struct {
	cmd    RefreshCommand
	hash   []byte
	out    Refreshed
	answer error // a refusal, returned after the transaction
	// client is the session's, empty while no session is known; result is what an answered refresh
	// counts as, RefreshInvalid unless set.
	client string
	result RefreshLabel
}

// Refresh rotates cmd's token (TDD-04 §3). A refusal that revokes the session commits the
// revocation and its audit, then answers SESSION_INVALID; other refusals change nothing.
func (r *Refresh) Refresh(ctx context.Context, cmd RefreshCommand) (Refreshed, error) {
	const op = "refresh"
	if len(cmd.Token) == 0 {
		return Refreshed{}, sessionInvalid()
	}
	h := sha256.Sum256(cmd.Token)
	c := &refreshCall{cmd: cmd, hash: h[:], result: RefreshInvalid}
	err := r.d.UnitOfWork.Do(ctx, func(ctx context.Context) error { return r.run(ctx, c) })
	switch {
	case c.answer != nil && (err == nil || errors.Is(err, errRefused)):
	case err != nil:
		return Refreshed{}, fmt.Errorf("%s: %w", op, err) // no outcome
	}
	if c.client != "" {
		r.d.Metrics.Refresh(ctx, c.client, c.result)
	}
	if c.answer != nil {
		return Refreshed{}, c.answer
	}
	return c.out, nil
}

// refuse records answer and rolls the transaction back.
func (c *refreshCall) refuse(answer error) error {
	c.answer = answer
	return errRefused
}

// run is the transaction of Refresh. The session row is the only lock it takes; the account is
// read without one (TDD-04 §3 step 3.1), so the lock order of G-5 holds.
func (r *Refresh) run(ctx context.Context, c *refreshCall) error {
	tok, s, err := r.d.Sessions.FindToken(ctx, c.hash, r.o.Grace)
	if hasCode(err, domain.CodeSessionInvalid) {
		return c.refuse(sessionInvalid())
	} else if err != nil {
		return err
	}
	c.client = s.ClientID
	if !s.Live {
		return c.refuse(sessionInvalid())
	}
	cl, ok := r.o.Clients[s.ClientID]
	if !ok || cl.BodyTransport != (c.cmd.Transport == RefreshByBody) {
		return c.refuse(sessionInvalid())
	}
	if !cl.BodyTransport && !slices.Contains(cl.Origins, c.cmd.Origin) {
		return c.refuse(originNotAllowed())
	}
	a, err := r.d.Accounts.Get(ctx, s.AccountID)
	if err != nil {
		return err
	}
	roles, err := r.d.Accounts.Roles(ctx, s.AccountID)
	if err != nil {
		return err
	}
	names := make([]string, len(roles))
	for i, role := range roles {
		names[i] = role.Name
	}
	if a.Status == account.StatusDeleted {
		return r.revoke(ctx, c, s, cl, session.RevokeAccountDeleted)
	}
	if _, err := account.TokenRoles(names, cl.AllowedRoles); err != nil {
		return r.revoke(ctx, c, s, cl, session.RevokeRolesRemoved)
	}
	if !tok.Current() {
		return r.rotated(ctx, c, tok, s, cl, a, names)
	}
	successor, err := refreshToken(r.d.Rand)
	if err != nil {
		return err
	}
	sh := sha256.Sum256(successor)
	rotated, err := r.d.Sessions.Rotate(ctx, s.ID, c.hash, sh[:], successor, r.o.IdleTTL)
	if err != nil {
		return err
	} else if !rotated {
		return errors.New("a current token did not rotate under the session lock")
	}
	c.result = RefreshOK
	return r.issue(c, s, cl, a, names, successor)
}

// rotated answers a token that was rotated already (TDD-04 §3 steps 4, 5). Within the grace
// window (Token.InGrace, the database's judgement) the chain is followed to its current token and
// that token is answered again with a new access token, storing nothing. Anything else is reuse:
// the session is revoked (refresh_reuse) and audited, and the answer is SESSION_INVALID. A broken
// chain (a stored successor gone missing) is a fault, returned as an error, never reuse.
func (r *Refresh) rotated(ctx context.Context, c *refreshCall, tok session.Token, s session.Session, cl RefreshClient, a account.Account, roles []string) error {
	if tok.InGrace {
		successor, found, err := r.d.Sessions.Successor(ctx, s.ID, c.hash, r.o.Grace)
		if err != nil {
			return err
		}
		if found {
			c.result = RefreshGrace
			return r.issue(c, s, cl, a, roles, successor)
		}
	}
	if _, err := r.d.Sessions.Revoke(ctx, s.ID, session.RevokeRefreshReuse); err != nil {
		return err
	}
	if err := r.d.Audit.Write(ctx, AuditEntry{AccountID: s.AccountID, ActorKind: ActorAnonymous,
		Action: auditRefreshReuse, Outcome: OutcomeFailure, ClientID: cl.ID, IP: c.cmd.IP,
		Details: map[string]any{"session_id": s.ID.String()}}); err != nil {
		return err
	}
	c.answer, c.result = sessionInvalid(), RefreshReuse
	return nil
}

// issue fills the answer: an access token from the account's status now, and successor.
func (r *Refresh) issue(c *refreshCall, s session.Session, cl RefreshClient, a account.Account, roles []string, successor session.Secret) error {
	access, err := r.d.Access.Issue(AccessGrant{SessionID: s.ID, ClientID: cl.ID, AMR: s.AMR, AuthTime: s.AuthTime,
		AccountID: a.ID, Status: a.Status, Roles: roles, Audience: cl.Audience, Allowed: cl.AllowedRoles})
	if err != nil {
		return err
	}
	now := r.d.Clock.Now()
	c.out = Refreshed{Access: access, ExpiresIn: access.ExpiresAt.Sub(now), SessionID: s.ID, Status: a.Status,
		StatusUntil: a.StatusUntil, Refresh: successor, RefreshMaxAge: max(s.AbsoluteExpiresAt.Sub(now), 0),
		BodyTransport: cl.BodyTransport}
	return nil
}

// revoke revokes the session for reason, audits it and answers SESSION_INVALID, committing both.
func (r *Refresh) revoke(ctx context.Context, c *refreshCall, s session.Session, cl RefreshClient, reason session.RevokeReason) error {
	if _, err := r.d.Sessions.Revoke(ctx, s.ID, reason); err != nil {
		return err
	}
	if err := r.d.Audit.Write(ctx, AuditEntry{AccountID: s.AccountID, ActorKind: ActorAccount, ActorID: s.AccountID.String(),
		Action: auditSessionRevoke, Outcome: OutcomeSuccess, ClientID: cl.ID, IP: c.cmd.IP,
		Details: map[string]any{"session_id": s.ID.String(), "reason": string(reason)}}); err != nil {
		return err
	}
	c.answer = sessionInvalid()
	return nil
}

package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// MySessionsDeps are the dependencies of MySessions.
type MySessionsDeps struct {
	UnitOfWork UnitOfWork
	Accounts   Accounts
	Sessions   Sessions
	Audit      AuditWriter
	Logger     *slog.Logger
}

// MySessionsOptions configure MySessions.
type MySessionsOptions struct {
	// Origins are the clients' own origins (TDD-04 §4.2).
	Origins ClientOrigins
	// Grace is refresh_reuse_grace, for finding a sign-out's refresh token.
	Grace time.Duration
}

// MySessions revokes the account's own sessions: one by id, every other, and sign-out (TDD-04
// §2). None of them emits an event.
type MySessions struct {
	d MySessionsDeps
	o MySessionsOptions
}

func (d MySessionsDeps) missing() []string {
	var out []string
	for _, f := range []struct {
		name string
		nil  bool
	}{
		{"UnitOfWork", d.UnitOfWork == nil}, {"Accounts", d.Accounts == nil}, {"Sessions", d.Sessions == nil},
		{"Audit", d.Audit == nil}, {"Logger", d.Logger == nil},
	} {
		if f.nil {
			out = append(out, f.name)
		}
	}
	return out
}

// NewMySessions returns the use case, refusing a missing dependency or a Grace outside (0,
// MaxRefreshReuseGrace].
func NewMySessions(d MySessionsDeps, o MySessionsOptions) (*MySessions, error) {
	if m := d.missing(); len(m) > 0 {
		return nil, fmt.Errorf("my sessions: missing %s", strings.Join(m, ", "))
	}
	if o.Grace <= 0 || o.Grace > MaxRefreshReuseGrace {
		return nil, errors.New("my sessions: grace must be in (0, MaxRefreshReuseGrace]")
	}
	o.Origins = o.Origins.clone()
	return &MySessions{d: d, o: o}, nil
}

// The audit actions of the account's own revocations.
const auditSessionRevokeOthers = "session.revoke_others"

// RevokeOne revokes the account's session id, which may be the caller's own (DELETE
// /v1/me/sessions/{id}): one transaction locks the session alone, so the account's version does
// not move. A session revoked already answers nil and writes nothing; one the account does not
// hold is NOT_FOUND.
func (m *MySessions) RevokeOne(ctx context.Context, cur CurrentSession, id uuid.UUID, meta RequestMeta) error {
	if err := m.o.Origins.Check(cur.ClientID, meta.Origin); err != nil {
		return err
	}
	return m.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		s, err := m.d.Sessions.LockSession(ctx, cur.AccountID, id)
		if err != nil {
			return err
		}
		revoked, err := m.d.Sessions.Revoke(ctx, s.ID, session.RevokeUserRevoked)
		if err != nil || !revoked {
			return err
		}
		return m.d.Audit.Write(ctx, m.entry(cur, meta, auditSessionRevoke,
			map[string]any{"session_id": s.ID.String(), "reason": string(session.RevokeUserRevoked)}))
	})
}

// RevokeOthers revokes every session of the account but the caller's and returns how many
// (DELETE /v1/me/sessions). It locks the account, then the caller's session, which must still be
// live (else TOKEN_INVALID, revoking nothing).
func (m *MySessions) RevokeOthers(ctx context.Context, cur CurrentSession, meta RequestMeta) (int, error) {
	if err := m.o.Origins.Check(cur.ClientID, meta.Origin); err != nil {
		return 0, err
	}
	var n int
	err := m.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		if _, err := m.d.Accounts.GetForUpdate(ctx, cur.AccountID); err != nil {
			if hasCode(err, domain.CodeNotFound) {
				return tokenInvalid()
			}
			return err
		}
		s, err := m.d.Sessions.LockSession(ctx, cur.AccountID, cur.SessionID)
		if hasCode(err, domain.CodeNotFound) || (err == nil && !s.Live) {
			return tokenInvalid()
		}
		if err != nil {
			return err
		}
		if n, err = m.d.Sessions.RevokeAllExcept(ctx, cur.AccountID, s.ID, session.RevokeUserRevoked); err != nil {
			return err
		}
		return m.d.Audit.Write(ctx, m.entry(cur, meta, auditSessionRevokeOthers, map[string]any{"count": n}))
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// entry is a success audit entry of the account acting through the caller's session.
func (m *MySessions) entry(cur CurrentSession, meta RequestMeta, action string, details map[string]any) AuditEntry {
	return AuditEntry{AccountID: cur.AccountID, ActorKind: ActorAccount, ActorID: cur.AccountID.String(),
		Action: action, Outcome: OutcomeSuccess, ClientID: cur.ClientID, IP: meta.IP, UserAgent: meta.UserAgent,
		Details: details}
}

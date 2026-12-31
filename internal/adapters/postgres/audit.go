package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/arafat-hasan/auth1/internal/app"
)

// Audit implements app.AuditWriter on auth_audit (TDD-01 §4). The row's at is the database's
// now(): the transaction's start inside UnitOfWork.Do, the statement's outside.
type Audit struct {
	db *bun.DB
}

// NewAudit returns the writer on db.
func NewAudit(db *bun.DB) *Audit {
	return &Audit{db: db}
}

// Write implements app.AuditWriter.
func (w *Audit) Write(ctx context.Context, e app.AuditEntry) error {
	if err := e.Check(); err != nil {
		return fmt.Errorf("write audit entry: %w", err)
	}
	details := e.Details
	if details == nil {
		details = map[string]any{}
	}
	body, err := detailsJSON(details)
	if err != nil {
		return fmt.Errorf("write audit entry: details: %w", err)
	}
	var ip any
	if e.IP.IsValid() {
		ip = e.IP.String()
	}
	if _, err := Conn(ctx, w.db).ExecContext(ctx, `
		INSERT INTO auth_audit (account_id, actor_kind, actor_id, on_behalf, action, outcome, client_id, ip, user_agent, details)
		VALUES (?, ?, nullif(?, ''), nullif(?, ''), ?, ?, nullif(?, ''), ?::inet, nullif(?, ''), ?::jsonb)`,
		uuid.NullUUID{UUID: e.AccountID, Valid: e.AccountID != uuid.Nil}, string(e.ActorKind), noNUL(e.ActorID), noNUL(e.OnBehalf),
		e.Action, string(e.Outcome), noNUL(e.ClientID), ip, noNUL(e.UserAgent), string(body)); err != nil {
		return fmt.Errorf("write audit entry: %w", err)
	}
	return nil
}

// noNUL replaces each NUL of s, which PostgreSQL cannot store: a refused request may hold one in
// its client id, say, and must be audited all the same.
func noNUL(s string) string { return strings.ReplaceAll(s, "\x00", "\uFFFD") }

// detailsJSON is details as JSON without a NUL.
func detailsJSON(details map[string]any) ([]byte, error) {
	body, err := json.Marshal(details)
	if err != nil || !bytes.Contains(body, []byte(`\u0000`)) {
		return body, err
	}
	var plain any
	if err := json.Unmarshal(body, &plain); err != nil {
		return nil, err
	}
	return json.Marshal(cleaned(plain))
}

func cleaned(v any) any {
	switch v := v.(type) {
	case string:
		return noNUL(v)
	case []any:
		for i := range v {
			v[i] = cleaned(v[i])
		}
	case map[string]any:
		for k := range v {
			v[k] = cleaned(v[k])
		}
	}
	return v
}

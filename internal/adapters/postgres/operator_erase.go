package postgres

import (
	"bytes"
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/uptrace/bun"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

// OperatorAccounts implements app.OperatorAccounts.
type OperatorAccounts struct {
	db   *bun.DB
	fc   app.FieldCrypto
	bidx app.BlindIndex
}

// NewOperatorAccounts returns the store on db, which seals the replacing values with fc and indexes
// them with bidx.
func NewOperatorAccounts(db *bun.DB, fc app.FieldCrypto, bidx app.BlindIndex) *OperatorAccounts {
	return &OperatorAccounts{db: db, fc: fc, bidx: bidx}
}

// erasedValue replaces the value of the identifier id: distinct for each, and no address.
func erasedValue(id uuid.UUID) []byte { return []byte("erased:" + id.String()) }

// Erase implements app.OperatorAccounts. It locks the account, its flows, their challenges and its
// sessions in that order (G-5), each before it deletes what references it. A registration or
// invitation flow stays, without its challenges: the purge finds an account that was never
// completed by it (pendingMark).
func (r *OperatorAccounts) Erase(ctx context.Context, id uuid.UUID) (app.ErasedAccount, error) {
	const op = "erase account"
	var n app.ErasedAccount
	t := txFrom(ctx)
	if t == nil {
		return n, fmt.Errorf("%s: %w", op, ErrNoTransaction)
	}
	locked, err := lockAccounts(ctx, t, []string{id.String()})
	if err != nil {
		return n, fmt.Errorf("%s: %w", op, err)
	}
	switch status, ok := locked[id]; {
	case !ok:
		return n, fmt.Errorf("%s: %w", op, app.ErrAccountUnknown)
	case status != string(account.StatusDeleted):
		return n, fmt.Errorf("%s: %w", op, app.ErrAccountNotDeleted)
	}

	if err := r.flows(ctx, t.tx, id, &n); err != nil {
		return n, fmt.Errorf("%s: %w", op, err)
	}
	sessions, err := lockIDs(ctx, t.tx, "SELECT id FROM sessions WHERE account_id = ? ORDER BY id FOR UPDATE", id)
	if err != nil {
		return n, fmt.Errorf("%s: lock sessions: %w", op, err)
	}
	n.Sessions = len(sessions)
	if err := deleteBy(ctx, t.tx, tableRefreshTokens, "session_id", sessions); err != nil {
		return n, fmt.Errorf("%s: %w", op, err)
	}
	if err := deleteBy(ctx, t.tx, "sessions", "id", sessions); err != nil {
		return n, fmt.Errorf("%s: %w", op, err)
	}
	if n.Throttles, err = affected(t.tx.ExecContext(ctx, "DELETE FROM sign_in_throttles WHERE account_id = ?", id)); err != nil {
		return n, fmt.Errorf("%s: throttles: %w", op, err)
	}
	// Closing an account erased these; one that expired while pending keeps them until its purge.
	for _, table := range []string{"password_credentials", tableTOTP, "recovery_codes"} {
		gone, err := affected(t.tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE account_id = ?", id))
		if err != nil {
			return n, fmt.Errorf("%s: delete %s: %w", op, table, err)
		}
		n.Credentials += gone
	}
	if err := r.names(ctx, t.tx, id, &n); err != nil {
		return n, fmt.Errorf("%s: %w", op, err)
	}
	// A row that a relay is sending goes too: the relay then finds its claim lost.
	if err := t.tx.QueryRowContext(ctx, `
		WITH gone AS (DELETE FROM outbox WHERE destination = 'delivery' AND subject = ? RETURNING published_at)
		SELECT count(*), count(*) FILTER (WHERE published_at IS NULL) FROM gone`, id).Scan(&n.Messages, &n.Unsent); err != nil {
		return n, fmt.Errorf("%s: messages: %w", op, err)
	}
	if n.AuditRows, err = affected(t.tx.ExecContext(ctx, `
		UPDATE auth_audit SET ip = NULL, user_agent = NULL
		WHERE account_id = ? AND (ip IS NOT NULL OR user_agent IS NOT NULL)`, id)); err != nil {
		return n, fmt.Errorf("%s: audit details: %w", op, err)
	}
	return n, nil
}

// flows deletes the account's flows but the registration or invitation, and every challenge.
func (r *OperatorAccounts) flows(ctx context.Context, tx bun.Tx, id uuid.UUID, n *app.ErasedAccount) error {
	if _, err := lockIDs(ctx, tx, "SELECT id FROM flows WHERE account_id = ? ORDER BY id FOR UPDATE", id); err != nil {
		return fmt.Errorf("lock flows: %w", err)
	}
	challenges, err := lockIDs(ctx, tx, `SELECT id FROM challenges WHERE flow_id IN (SELECT id FROM flows WHERE account_id = ?)
		ORDER BY id FOR UPDATE`, id)
	if err != nil {
		return fmt.Errorf("lock challenges: %w", err)
	}
	n.Challenges = len(challenges)
	if err := deleteBy(ctx, tx, "challenge_sends", "challenge_id", challenges); err != nil {
		return err
	}
	if err := deleteBy(ctx, tx, tableChallenges, "id", challenges); err != nil {
		return err
	}
	if n.Flows, err = affected(tx.ExecContext(ctx,
		"DELETE FROM flows WHERE account_id = ? AND kind NOT IN ('registration', 'invitation')", id)); err != nil {
		return fmt.Errorf("delete flows: %w", err)
	}
	return nil
}

// names replaces the display name and the identifiers' values. An identifier that has its
// replacing index already is left, so a second run changes nothing.
func (r *OperatorAccounts) names(ctx context.Context, tx bun.Tx, id uuid.UUID, n *app.ErasedAccount) error {
	name, err := r.fc.Seal(app.NewPlace(tableAccounts, "display_name", id), nil)
	if err != nil {
		return fmt.Errorf("display name: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "UPDATE accounts SET display_name = ? WHERE id = ?", name, id); err != nil {
		return fmt.Errorf("display name: %w", err)
	}
	identifiers, err := readIndexed(ctx, tx, `SELECT id, type, value, value_bidx, false FROM identifiers
		WHERE account_id = ? ORDER BY id`, id)
	if err != nil {
		return fmt.Errorf("identifiers: %w", err)
	}
	for _, v := range identifiers {
		bidx, err := r.bidx.Compute(v.kind, erasedValue(v.id))
		if err != nil {
			return fmt.Errorf("identifiers: %w", err)
		}
		if bytes.Equal(bidx, v.bidx) {
			continue
		}
		value, err := r.fc.Seal(app.NewPlace(tableIdentifiers, "value", v.id), erasedValue(v.id))
		if err != nil {
			return fmt.Errorf("identifiers: %w", err)
		}
		if _, err := tx.ExecContext(ctx, "UPDATE identifiers SET value = ?, value_bidx = ? WHERE id = ?", value, bidx, v.id); err != nil {
			return fmt.Errorf("identifiers: %w", err)
		}
		n.Identifiers++
	}
	return nil
}

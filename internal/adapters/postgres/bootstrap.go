package postgres

import (
	"context"
	"fmt"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"github.com/arafat-hasan/auth1/internal/app"
)

// Bootstrap implements app.BootstrapStore (TDD-02 §8.1).
type Bootstrap struct {
	db   *bun.DB
	bidx app.BlindIndex
}

var _ app.BootstrapStore = (*Bootstrap)(nil)

// NewBootstrap returns the store on db.
func NewBootstrap(db *bun.DB, bidx app.BlindIndex) *Bootstrap { return &Bootstrap{db: db, bidx: bidx} }

// RoleHeld implements app.BootstrapStore.
func (r *Bootstrap) RoleHeld(ctx context.Context, roles []string) (bool, error) {
	var held bool
	if err := Conn(ctx, r.db).QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM account_roles r JOIN accounts a ON a.id = r.account_id
		WHERE r.role = ANY(?) AND a.status NOT IN ('pending', 'deleted'))`, pgdialect.Array(roles)).Scan(&held); err != nil {
		return false, fmt.Errorf("find a role's holder: %w", err)
	}
	return held, nil
}

// Invited implements app.BootstrapStore.
func (r *Bootstrap) Invited(ctx context.Context, idType, value string, roles []string) (bool, error) {
	bidx, err := r.bidx.Compute(idType, []byte(value))
	if err != nil {
		return false, fmt.Errorf("find an invited identifier: %w", err)
	}
	var invited, open bool
	if err := Conn(ctx, r.db).QueryRowContext(ctx, `SELECT count(*) > 0, coalesce(bool_or(EXISTS (
			SELECT 1 FROM flows f WHERE f.account_id = a.id AND f.kind = 'invitation'
			AND `+flowLive+`)), false)
		FROM identifiers i JOIN accounts a ON a.id = i.account_id
		WHERE i.type = ? AND i.value_bidx = ? AND i.retired_at IS NULL AND a.status = 'pending'
		AND EXISTS (SELECT 1 FROM account_roles r WHERE r.account_id = a.id AND r.role = ANY(?))`,
		idType, bidx, pgdialect.Array(roles)).Scan(&invited, &open); err != nil {
		return false, fmt.Errorf("find an invited identifier: %w", err)
	}
	if invited && !open {
		return false, app.ErrInvitationExpired
	}
	return invited, nil
}

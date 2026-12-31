package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// expiredPendingRegistration is the condition of a registration or invitation flow of a pending
// account (TDD-02 §2.5 step 2), on flows f.
const expiredPendingRegistration = `f.kind IN ('registration', 'invitation')
	AND EXISTS (SELECT 1 FROM accounts a WHERE a.id = f.account_id AND a.status = 'pending')`

// ExpiredPending implements app.ExpiringFlows.
func (r *Flows) ExpiredPending(ctx context.Context, limit int) ([]flow.Flow, error) {
	rows, err := Conn(ctx, r.db).QueryContext(ctx, "SELECT "+flowColumns+" FROM flows f WHERE "+flowOpen+
		" AND f.expires_at <= now() AND "+expiredPendingRegistration+" ORDER BY f.expires_at, f.id LIMIT ?", limit)
	if err != nil {
		return nil, fmt.Errorf("expired flows: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []flow.Flow
	for rows.Next() {
		f, err := scanFlow(rows)
		if err != nil {
			return nil, fmt.Errorf("expired flows: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("expired flows: %w", err)
	}
	return out, nil
}

// LockExpired implements app.ExpiringFlows.
func (r *Flows) LockExpired(ctx context.Context, f flow.Flow) (flow.Flow, error) {
	t := txFrom(ctx)
	if t == nil {
		return flow.Flow{}, fmt.Errorf("lock expired flow: %w", ErrNoTransaction)
	}
	if t.account(f.AccountID) == nil {
		return flow.Flow{}, fmt.Errorf("lock expired flow: %w", ErrLockOrder)
	}
	got, err := scanFlow(t.tx.QueryRowContext(ctx, "SELECT "+flowColumns+" FROM flows f "+
		"WHERE f.id = ? AND f.account_id = ? AND "+flowOpen+" AND f.expires_at <= now() FOR UPDATE",
		f.ID, f.AccountID))
	if errors.Is(err, sql.ErrNoRows) {
		return flow.Flow{}, notFound("flow")
	}
	if err != nil {
		return flow.Flow{}, fmt.Errorf("lock expired flow: %w", err)
	}
	t.lockFlow(got.ID, got.Kind)
	return got, nil
}

// CloseExpired implements app.ExpiringFlows. The flows are taken FOR UPDATE SKIP LOCKED, and
// their challenges are updated only through them: every request that writes a challenge holds its
// flow's lock first (G-5), so the statement waits at most for a concurrent CloseExpiredChallenges,
// which never waits itself.
func (r *Flows) CloseExpired(ctx context.Context, limit int) (int, error) {
	var (
		n       int
		expired []byte
	)
	err := Conn(ctx, r.db).QueryRowContext(ctx, `
		WITH due AS (
			SELECT f.id FROM flows f
			WHERE `+flowOpen+` AND f.expires_at <= now() AND NOT (`+expiredPendingRegistration+`)
			ORDER BY f.expires_at, f.id LIMIT ?
			FOR UPDATE OF f SKIP LOCKED),
		f AS (
			UPDATE flows SET cancelled_at = now(), close_reason = 'expired', pending_secret = NULL
			WHERE id IN (SELECT id FROM due)
			RETURNING id),
		c AS (
			UPDATE challenges SET closed_at = now(), secret = NULL
			WHERE flow_id IN (SELECT id FROM f) AND closed_at IS NULL
			`+returnClosed+`)
		SELECT (SELECT count(*) FROM f), `+expiredClosed, limit).Scan(&n, &expired)
	if err != nil {
		return 0, fmt.Errorf("close expired flows: %w", err)
	}
	if err := r.countExpired(ctx, expired); err != nil {
		return 0, err
	}
	return n, nil
}

// OldestExpired returns how long ago the oldest flow still open expired, by the database's clock; 0
// without one. It locks nothing and reads one row of the index flows_open_expiry.
func (r *Flows) OldestExpired(ctx context.Context) (time.Duration, error) {
	var micros int64
	err := Conn(ctx, r.db).QueryRowContext(ctx, `SELECT coalesce((SELECT greatest(0, extract(epoch FROM now() - f.expires_at) * 1000000)::bigint
		FROM flows f WHERE `+flowOpen+` ORDER BY f.expires_at LIMIT 1), 0)`).Scan(&micros)
	if err != nil {
		return 0, fmt.Errorf("oldest expired flow: %w", err)
	}
	return time.Duration(micros) * time.Microsecond, nil
}

// CloseExpiredChallenges implements app.ExpiringFlows.
func (r *Flows) CloseExpiredChallenges(ctx context.Context, limit int) (map[flow.Purpose]int, error) {
	rows, err := Conn(ctx, r.db).QueryContext(ctx, `
		WITH c AS (
			UPDATE challenges SET closed_at = now(), secret = NULL
			WHERE id IN (
				SELECT id FROM challenges
				WHERE closed_at IS NULL AND expires_at <= now()
				ORDER BY expires_at, id LIMIT ?
				FOR UPDATE SKIP LOCKED)
			RETURNING purpose)
		SELECT purpose, count(*) FROM c GROUP BY purpose`, limit)
	if err != nil {
		return nil, fmt.Errorf("close expired challenges: %w", err)
	}
	defer func() { _ = rows.Close() }()
	closed := map[flow.Purpose]int{}
	for rows.Next() {
		var (
			p string
			n int
		)
		if err := rows.Scan(&p, &n); err != nil {
			return nil, fmt.Errorf("close expired challenges: %w", err)
		}
		closed[flow.Purpose(p)] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("close expired challenges: %w", err)
	}
	return closed, nil
}

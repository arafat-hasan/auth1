package postgres_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// seedFlow writes a flow of kind on accountID, closed by set (an assignment list), with one
// challenge closed at the same age, sent once, and returns its id.
func (e *retentionEnv) seedFlow(t *testing.T, accountID uuid.UUID, kind flow.Kind, set string) uuid.UUID {
	t.Helper()
	id, ch := e.ids.New(), e.ids.New()
	e.exec(t, `INSERT INTO flows (id, kind, account_id, client_id, expires_at, created_at)
		VALUES (?, ?, ?, 'web', now() + interval '1 hour', now() - interval '1 year')`, id, string(kind), accountID)
	if set != "" {
		e.exec(t, "UPDATE flows SET "+set+" WHERE id = ?", id)
	}
	e.exec(t, `INSERT INTO challenges (id, flow_id, purpose, method, target_value, target_bidx, secret_mac, max_attempts,
			expires_at, closed_at, created_at)
		SELECT ?, id, 'verify_identifier', 'email_code', '\x00', '\x00', '\x00', 3, now(), coalesce(completed_at, cancelled_at), now()
		FROM flows WHERE id = ?`, ch, id)
	e.exec(t, "INSERT INTO challenge_sends (challenge_id, send, target_bidx, sent_at) VALUES (?, 1, '\\x00', now())", ch)
	return id
}

// sortedIDs are ids as sorted text.
func sortedIDs(ids ...uuid.UUID) []string {
	var out []string
	for _, id := range ids {
		out = append(out, id.String())
	}
	slices.Sort(out)
	return out
}

func TestPurgeChallenges(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	acc := e.flowAccount(t)
	e.seedFlow(t, acc, flow.KindSignIn, "completed_at = now() - interval '31 days'")
	newer := e.seedFlow(t, acc, flow.KindSignIn, "completed_at = now() - interval '29 days'")
	open := e.seedFlow(t, acc, flow.KindSignIn, "") // created a year ago, never closed
	// Closed long ago in a flow that is still open, which may read it.
	waiting := e.seedFlow(t, acc, flow.KindRegistration, "")
	e.exec(t, "UPDATE challenges SET closed_at = now() - interval '31 days' WHERE flow_id = ?", waiting)
	e.purge(t, e.ret.PurgeChallenges, 30*day, 1)
	e.check(t, "challenges", sortedIDs(newer, open, waiting), "SELECT flow_id::text FROM challenges")
	e.check(t, "sends", sortedIDs(newer, open, waiting), "SELECT c.flow_id::text FROM challenge_sends s LEFT JOIN challenges c ON c.id = s.challenge_id")

	e.exec(t, "UPDATE flows SET cancelled_at = now(), close_reason = 'expired' WHERE id = ?", waiting)
	e.purge(t, e.ret.PurgeChallenges, 30*day, 1)
	e.check(t, "challenges once the flow closed", sortedIDs(newer, open), "SELECT flow_id::text FROM challenges")
}

func TestPurgeFlows(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	live, deleted := e.flowAccount(t), e.flowAccount(t)
	e.exec(t, "UPDATE accounts SET status = 'deleted', status_changed_at = now() - interval '60 days' WHERE id = ?", deleted)
	const old = "now() - interval '31 days'"
	e.seedFlow(t, live, flow.KindSignIn, "completed_at = "+old)
	e.seedFlow(t, live, flow.KindSignIn, "cancelled_at = "+old+", close_reason = 'expired'")
	e.seedFlow(t, live, flow.KindInvitation, "cancelled_at = "+old+", close_reason = 'replaced'")
	e.seedFlow(t, deleted, flow.KindRegistration, "completed_at = "+old)
	keep := []uuid.UUID{
		e.seedFlow(t, live, flow.KindSignIn, "completed_at = now() - interval '29 days'"),
		e.seedFlow(t, live, flow.KindSignIn, ""), // open, however old
		// The mark of an account deleted while pending is its account's purge's to remove.
		e.seedFlow(t, deleted, flow.KindInvitation, "cancelled_at = (SELECT status_changed_at FROM accounts WHERE id = flows.account_id)"),
	}
	e.purge(t, e.ret.PurgeFlows, 30*day, 4)
	e.check(t, "flows", sortedIDs(keep...), "SELECT id::text FROM flows")
	e.check(t, "challenges", sortedIDs(keep...), "SELECT flow_id::text FROM challenges")
	e.check(t, "sends", sortedIDs(keep...), "SELECT c.flow_id::text FROM challenge_sends s LEFT JOIN challenges c ON c.id = s.challenge_id")

	if _, err := e.ret.PurgeFlows(t.Context(), 30*day, 1); !errors.Is(err, postgres.ErrNoTransaction) {
		t.Errorf("outside a transaction: %v, want ErrNoTransaction", err)
	}
}

// TestPurgeSessions checks that a session ends when it was revoked, or else at the earlier of its
// expiries, and that a live one stays however old it is.
func TestPurgeSessions(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	acc := e.flowAccount(t)
	for name, times := range map[string][3]string{ // idle expiry, absolute expiry, revocation, in days from now
		"idle old":            {"-91", "-61", "NULL"},
		"absolute old":        {"5", "-91", "NULL"},
		"revoked old":         {"5", "10", "-91"},
		"idle recent":         {"-89", "-60", "NULL"},
		"absolute recent":     {"5", "-89", "NULL"},
		"revoked recent":      {"5", "10", "-89"},
		"expired, revoked":    {"-200", "-200", "-89"},
		"live, a year of age": {"5", "10", "NULL"},
	} {
		id := e.ids.New()
		e.exec(t, `INSERT INTO sessions (id, account_id, client_id, amr, auth_time, user_agent, created_at, last_used_at,
				idle_expires_at, absolute_expires_at, revoked_at)
			VALUES (?, ?, 'web', '{pwd}', now(), ?, now() - interval '365 days', now(),
				now() + `+times[0]+` * interval '1 day', now() + `+times[1]+` * interval '1 day', now() + `+times[2]+` * interval '1 day')`,
			id, acc, name)
		e.exec(t, `INSERT INTO refresh_tokens (token_hash, session_id, issued_at)
			SELECT sha256((?0::text || n)::bytea), ?1, now() FROM generate_series(1, 3) n`, name, id)
	}
	e.purge(t, e.ret.PurgeRevokedSessions, 90*day, 1)
	e.purge(t, e.ret.PurgeExpiredSessions, 90*day, 2)
	want := []string{"absolute recent", "expired, revoked", "idle recent", "live, a year of age", "revoked recent"}
	e.check(t, "sessions", want, "SELECT user_agent FROM sessions")
	e.check(t, "sessions with 3 tokens", want, `SELECT s.user_agent FROM refresh_tokens r LEFT JOIN sessions s ON s.id = r.session_id
		GROUP BY s.user_agent HAVING count(*) = 3`)
}

// TestPurgeFlowsBatch checks that a batch of flows takes at most its limit, oldest first.
func TestPurgeFlowsBatch(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	acc := e.flowAccount(t)
	newest := e.seedFlow(t, acc, flow.KindSignIn, "completed_at = now() - interval '31 days'")
	e.seedFlow(t, acc, flow.KindSignIn, "cancelled_at = now() - interval '33 days', close_reason = 'expired'")
	e.seedFlow(t, acc, flow.KindSignIn, "completed_at = now() - interval '32 days'")
	e.purgeN(t, e.ret.PurgeFlows, 30*day, 2, 2)
	e.check(t, "flows", sortedIDs(newest), "SELECT id::text FROM flows")
}

// TestPurgeFlowsLocks checks that the purge of flows skips a flow that a request holds, and gives up
// on a challenge held for longer than its lock timeout, deleting nothing.
func TestPurgeFlowsLocks(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	acc := e.flowAccount(t)
	held := e.seedFlow(t, acc, flow.KindSignIn, "completed_at = now() - interval '32 days'")
	hold := func(query string) (release func()) {
		t.Helper()
		tx, err := e.su.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(t.Context(), query, held); err != nil {
			t.Fatal(err)
		}
		return func() { _ = tx.Rollback() }
	}
	purge := func() (n int, err error) {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		err = e.uow.Do(ctx, func(ctx context.Context) error {
			var err error
			n, err = e.ret.PurgeFlows(ctx, 30*day, 100)
			return err
		})
		return n, err
	}

	release := hold("SELECT 1 FROM flows WHERE id = ? FOR UPDATE")
	defer release()
	e.seedFlow(t, acc, flow.KindSignIn, "completed_at = now() - interval '31 days'")
	if n, err := purge(); err != nil || n != 1 {
		t.Errorf("purge beside a held flow = %d, %v; want the other one, at once", n, err)
	}
	e.check(t, "flows", sortedIDs(held), "SELECT id::text FROM flows")
	release()

	release = hold("SELECT 1 FROM challenges WHERE flow_id = ? FOR UPDATE")
	defer release()
	var pg *pgconn.PgError
	if _, err := purge(); !errors.As(err, &pg) || pg.Code != "55P03" {
		t.Errorf("purge beside a held challenge: %v, want lock_not_available", err)
	}
	e.check(t, "flows", sortedIDs(held), "SELECT id::text FROM flows")
	release()
	e.purge(t, e.ret.PurgeFlows, 30*day, 1)
}

// TestPurgeSkipsLockedSession checks that a purge does not wait for a request that holds the
// session, nor delete it.
func TestPurgeSkipsLockedSession(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	acc := e.flowAccount(t)
	id := e.ids.New()
	e.exec(t, `INSERT INTO sessions (id, account_id, client_id, amr, auth_time, created_at, last_used_at, idle_expires_at, absolute_expires_at)
		VALUES (?, ?, 'web', '{pwd}', now(), now(), now(), now() - interval '1 year', now() - interval '1 year')`, id, acc)
	e.do(t, func(ctx context.Context) error {
		if _, err := postgres.NewSessions(e.app, e.fc).LockSession(ctx, acc, id); err != nil {
			return err
		}
		other, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
		defer cancel()
		if n, err := e.ret.PurgeExpiredSessions(other, 90*day, 100); err != nil || n != 0 { //nolint:contextcheck // outside this transaction
			t.Errorf("purge beside the lock = %d, %v; want 0 at once", n, err)
		}
		return nil
	})
	e.purge(t, e.ret.PurgeExpiredSessions, 90*day, 1)
}

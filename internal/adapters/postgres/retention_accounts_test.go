package postgres_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
)

// expireNow opens a registration on a new account and expires it with the flow-expiry job.
func (e *retentionEnv) expireNow(t *testing.T, kind flow.Kind) uuid.UUID {
	t.Helper()
	f := e.openFlow(t, kind)
	e.expire(t, f.ID, 60)
	job, err := app.NewFlowExpiry(app.FlowExpiryDeps{UnitOfWork: e.uow, Accounts: e.repo, Flows: e.flows, Expiring: e.flows,
		Outbox: postgres.NewOutbox(e.app, e.ids), Audit: postgres.NewAudit(e.app), Metrics: fakes.NewMetrics()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := job.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	return f.AccountID
}

// age moves the account's deletion and its flows' closing into the past together, as if the one
// transaction that wrote both had run then.
func (e *retentionEnv) age(t *testing.T, id uuid.UUID, d time.Duration) {
	t.Helper()
	e.exec(t, "UPDATE accounts SET status_changed_at = status_changed_at - make_interval(secs => ?) WHERE id = ?", d.Seconds(), id)
	e.exec(t, `UPDATE flows SET completed_at = completed_at - make_interval(secs => ?0), cancelled_at = cancelled_at - make_interval(secs => ?0)
		WHERE account_id = ?1`, d.Seconds(), id)
}

// fill gives the account a row in every table that references it and that it has none in yet, the
// tables a pending account never uses included: a purge that forgot one would fail on it.
func (e *retentionEnv) fill(t *testing.T, id uuid.UUID) {
	t.Helper()
	session := e.ids.New()
	e.exec(t, `INSERT INTO sessions (id, account_id, client_id, amr, auth_time, created_at, last_used_at, idle_expires_at, absolute_expires_at)
		VALUES (?, ?, 'web', '{pwd}', now(), now(), now(), now(), now())`, session, id)
	e.exec(t, "INSERT INTO refresh_tokens (token_hash, session_id, issued_at) VALUES (sha256(?::text::bytea), ?, now())", session, session)
	e.exec(t, "INSERT INTO sign_in_throttles (account_id, bucket, updated_at) VALUES (?, 'untrusted', now())", id)
	e.exec(t, "INSERT INTO totp_factors (account_id, secret, created_at) VALUES (?, '\\x00', now())", id)
	e.exec(t, "INSERT INTO recovery_codes (id, account_id, code_mac, batch, created_at) VALUES (?, ?, '\\x00', ?, now())", e.ids.New(), id, id)
	e.exec(t, `INSERT INTO challenge_sends (challenge_id, send, target_bidx, sent_at)
		SELECT c.id, 1, c.target_bidx, now() FROM challenges c JOIN flows f ON f.id = c.flow_id WHERE f.account_id = ?`, id)
}

// referencing lists the tables that reference accounts, directly or through another table.
func (e *retentionEnv) referencing(t *testing.T) []string {
	t.Helper()
	return e.strings(t, `
		WITH RECURSIVE r (oid) AS (
			SELECT 'accounts'::regclass::oid
			UNION
			SELECT c.conrelid FROM pg_constraint c JOIN r ON c.confrelid = r.oid WHERE c.contype = 'f')
		SELECT oid::regclass::text FROM r WHERE oid <> 'accounts'::regclass`)
}

// TestPurgeExpiredAccounts checks that purging an account that expired while pending removes its
// row and every row that references it, in every table that can, and leaves its audit rows and
// its unpublished outbox rows, which the relay still sends.
func TestPurgeExpiredAccounts(t *testing.T) {
	t.Parallel()
	for _, kind := range []flow.Kind{flow.KindRegistration, flow.KindInvitation} {
		t.Run(string(kind), func(t *testing.T) {
			t.Parallel()
			e := retentionDB(t)
			id := e.expireNow(t, kind)
			e.fill(t, id)
			e.exec(t, `INSERT INTO outbox (id, destination, subject, account_version, type, body, created_at, next_attempt_at, parked_at, attempts)
				VALUES (gen_random_uuid(), 'event', ?0, 1001, 'account.registration_expired', '{}', now(), now(), now(), 20),
				       (gen_random_uuid(), 'event', ?0, 1002, 'account.registration_expired', '{}', now(), now() + interval '30 seconds', NULL, 1)`, id)
			e.age(t, id, 7*day+time.Second)

			// A table that comes to reference accounts needs a row in fill and a delete in the purge.
			tables := e.referencing(t)
			if len(tables) < 11 {
				t.Fatalf("tables referencing accounts: %q", tables)
			}
			for _, table := range tables {
				if n := e.strings(t, "SELECT 'row' FROM "+table); len(n) == 0 {
					t.Errorf("the fixture has no row in %s", table)
				}
			}

			e.purge(t, e.ret.PurgeExpiredAccounts, 7*day, 1)
			for _, table := range append(tables, "accounts") {
				if n := e.strings(t, "SELECT 'row' FROM "+table); len(n) != 0 {
					t.Errorf("%d rows are left in %s", len(n), table)
				}
			}
			e.check(t, "audit", []string{"registration.expire"}, "SELECT action FROM auth_audit WHERE account_id = ?", id)
			e.check(t, "outbox", []string{"leased", "parked", "pending"}, `
				SELECT CASE WHEN parked_at IS NOT NULL THEN 'parked' WHEN attempts > 0 THEN 'leased' ELSE 'pending' END
				FROM outbox WHERE subject = ?`, id)
			claimed, err := postgres.NewEventOutbox(e.app, e.uow).Claim(t.Context(), 10, time.Minute)
			if err != nil || len(claimed.Rows) != 1 || claimed.Rows[0].Row.Type != app.EventRegistrationExpired {
				t.Errorf("the relay claims %+v, %v; want the account's registration_expired", claimed.Rows, err)
			}
		})
	}
}

// TestPurgeAccountsBatch checks that a batch of accounts takes at most its limit, oldest first.
func TestPurgeAccountsBatch(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	ids := []uuid.UUID{e.expireNow(t, flow.KindRegistration), e.expireNow(t, flow.KindInvitation), e.expireNow(t, flow.KindRegistration)}
	for i, days := range []time.Duration{8, 10, 9} {
		e.age(t, ids[i], days*day)
	}
	e.purgeN(t, e.ret.PurgeExpiredAccounts, 7*day, 2, 2)
	e.check(t, "accounts", sortedIDs(ids[0]), "SELECT id::text FROM accounts")
}

// TestPurgeClosedPendingAccount checks that an account a service closed while it was pending is
// purged as an expired one is: one transaction cancels its flow and deletes it (TDD-02 §9).
func TestPurgeClosedPendingAccount(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	f := e.openFlow(t, flow.KindInvitation)
	e.locked(t, f, func(ctx context.Context, lf flow.Flow) error {
		if err := e.flows.Cancel(ctx, lf.ID, flow.CloseAccountClosed); err != nil {
			return err
		}
		d, err := account.Transition(account.StatusPending, account.Change{To: account.StatusDeleted}, nil, time.Now())
		if err != nil {
			return err
		}
		return e.repo.ApplyStatus(ctx, f.AccountID, d)
	})
	e.age(t, f.AccountID, 7*day-time.Minute)
	e.purge(t, e.ret.PurgeExpiredAccounts, 7*day, 0)
	e.age(t, f.AccountID, 2*time.Minute)
	e.purge(t, e.ret.PurgeExpiredAccounts, 7*day, 1)
	e.check(t, "accounts", nil, "SELECT id::text FROM accounts")
}

// TestPurgeKeepsAccounts checks that no account but one deleted while pending is ever purged.
func TestPurgeKeepsAccounts(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	const closed = "status = 'deleted', status_changed_at = now() - interval '1 year'"
	const old = "now() - interval '2 years'"
	var want []string
	for _, tc := range []struct{ name, account, flow string }{
		{"closed after it was active", closed, "completed_at = " + old},
		{"closed, its registration purged", closed, ""},
		{"closed, with an earlier invitation replaced", closed, "cancelled_at = " + old + ", close_reason = 'replaced'"},
		{"closed, with an earlier flow expired", closed, "cancelled_at = " + old + ", close_reason = 'expired'"},
		{"active, a flow cancelled as it changed", "status = 'active', status_changed_at = " + old,
			"cancelled_at = (SELECT status_changed_at FROM accounts WHERE id = flows.account_id), close_reason = 'expired'"},
		{"suspended", "status = 'suspended', status_reason = 'x', status_changed_at = " + old, "completed_at = " + old},
		{"banned", "status = 'banned', status_reason = 'x', status_changed_at = " + old, "completed_at = " + old},
		{"pending", "status_changed_at = " + old, "cancelled_at = " + old + ", close_reason = 'replaced'"},
	} {
		id := e.flowAccount(t)
		e.exec(t, "UPDATE accounts SET registered_via = ?, "+tc.account+" WHERE id = ?", tc.name, id)
		if tc.flow != "" {
			e.seedFlow(t, id, flow.KindInvitation, tc.flow)
		}
		want = append(want, tc.name)
	}
	recent := e.expireNow(t, flow.KindRegistration)
	e.age(t, recent, 7*day-time.Minute)
	e.exec(t, "UPDATE accounts SET registered_via = 'expired recently' WHERE id = ?", recent)
	// A sign-in flow cancelled as an account closed says nothing about a registration.
	signIn := e.flowAccount(t)
	e.exec(t, "UPDATE accounts SET registered_via = 'closed during a sign-in', "+closed+" WHERE id = ?", signIn)
	e.seedFlow(t, signIn, flow.KindSignIn, "cancelled_at = (SELECT status_changed_at FROM accounts WHERE id = flows.account_id)")
	want = append(want, "expired recently", "closed during a sign-in")
	slices.Sort(want)

	e.purge(t, e.ret.PurgeExpiredAccounts, 7*day, 0)
	e.purge(t, e.ret.PurgeFlows, 7*day, 8) // and again once the closed flows are gone
	e.purge(t, e.ret.PurgeExpiredAccounts, 7*day, 0)
	e.check(t, "accounts", want, "SELECT registered_via FROM accounts")

	if _, err := e.ret.PurgeExpiredAccounts(t.Context(), 7*day, 1); !errors.Is(err, postgres.ErrNoTransaction) {
		t.Errorf("outside a transaction: %v, want ErrNoTransaction", err)
	}
}

// TestPurgeAccountsSkipsLocked checks that the purge leaves an account another transaction holds,
// at once, and takes it at the next run.
func TestPurgeAccountsSkipsLocked(t *testing.T) {
	t.Parallel()
	e := retentionDB(t)
	id := e.expireNow(t, flow.KindRegistration)
	e.age(t, id, 8*day)
	e.do(t, func(ctx context.Context) error {
		if _, err := e.repo.GetForUpdate(ctx, id); err != nil {
			return err
		}
		other, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
		defer cancel()
		return e.uow.Do(other, func(ctx context.Context) error { //nolint:contextcheck // a second transaction, beside this one
			n, err := e.ret.PurgeExpiredAccounts(ctx, 7*day, 10)
			if n != 0 {
				t.Errorf("purged %d locked accounts", n)
			}
			return err
		})
	})
	e.purge(t, e.ret.PurgeExpiredAccounts, 7*day, 1)
}

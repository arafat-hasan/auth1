package app_test

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

var _ app.PurgeStore = (*postgres.Retention)(nil)

// defaultWindows are the horizons of the default configuration.
var defaultWindows = app.PurgeWindows{ExpiredRegistrations: 7 * 24 * time.Hour, ClosedChallenges: 30 * 24 * time.Hour,
	EndedSessions: 90 * 24 * time.Hour, IdempotencyKeys: 24 * time.Hour, PublishedOutbox: 7 * 24 * time.Hour}

func (e *mfaEnv) purge(t *testing.T, w app.PurgeWindows) *app.Purge {
	t.Helper()
	p, err := app.NewPurge(e.uow, postgres.NewRetention(e.db), w, slog.New(slog.NewTextHandler(e.logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// purgeSeed writes, for each of n numbers, one row of every kind, aged a year: an account deleted
// while pending with its flow, challenge, session and token, and on the account ?1 a closed flow
// with a challenge, a revoked and an expired session with tokens.
const purgeSeed = `
CREATE TEMP TABLE p AS SELECT n, gen_random_uuid() AS acc, gen_random_uuid() AS f1, gen_random_uuid() AS f2,
	now() - interval '1 year' AS at FROM generate_series(1, ?0) n;
INSERT INTO accounts (id, status, status_changed_at, display_name, locale, registered_via, created_at, updated_at)
	SELECT acc, 'deleted', at, '\x00', 'en', 'purge-me', at, at FROM p;
INSERT INTO flows (id, kind, account_id, client_id, expires_at, cancelled_at, close_reason, created_at)
	SELECT f1, 'registration', acc, 'web', at, at, 'expired', at FROM p
	UNION ALL SELECT f2, 'sign_in', ?1, 'web', at, at, 'expired', at FROM p;
INSERT INTO challenges (id, flow_id, purpose, method, target_value, target_bidx, secret_mac, max_attempts, expires_at, closed_at, created_at)
	SELECT gen_random_uuid(), f, 'resume', 'email_code', '\x00', '\x00', '\x00', 3, at, at, at
	FROM (SELECT f1 AS f, at FROM p UNION ALL SELECT f2, at FROM p) x;
INSERT INTO challenge_sends (challenge_id, send, target_bidx, sent_at) SELECT id, 1, '\x00', now() FROM challenges;
INSERT INTO sessions (id, account_id, client_id, amr, auth_time, user_agent, created_at, last_used_at, idle_expires_at, absolute_expires_at, revoked_at)
	SELECT gen_random_uuid(), a, 'web', '{pwd}', at, 'purge-me', at, at, at, at, r
	FROM (SELECT acc AS a, at, at AS r FROM p UNION ALL SELECT ?1, at, at FROM p UNION ALL SELECT ?1, at, NULL FROM p) x;
INSERT INTO refresh_tokens (token_hash, session_id, issued_at) SELECT sha256(id::text::bytea), id, created_at FROM sessions WHERE user_agent = 'purge-me';
INSERT INTO client_assertions (client_id, jti, expires_at) SELECT 'billing', acc::text, at FROM p;
INSERT INTO idempotency_keys (caller, key, request_hash, created_at) SELECT 'service:a', acc::text, '\x00', at FROM p;
INSERT INTO sms_budget (hour, sent) SELECT at - n * interval '1 hour', 1 FROM p;
INSERT INTO outbox (id, destination, type, body, created_at, next_attempt_at, published_at)
	SELECT gen_random_uuid(), 'delivery', 'purge-me', jsonb_build_object('request_id', acc), at, at, at FROM p;
DROP TABLE p;`

// purgeLeft counts what purgeSeed wrote.
const purgeLeft = `SELECT (SELECT count(*) FROM accounts WHERE registered_via = 'purge-me')
	+ (SELECT count(*) FROM flows WHERE created_at < now() - interval '300 days')
	+ (SELECT count(*) FROM challenges WHERE created_at < now() - interval '300 days')
	+ (SELECT count(*) FROM sessions WHERE user_agent = 'purge-me')
	+ (SELECT count(*) FROM refresh_tokens WHERE issued_at < now() - interval '300 days')
	+ (SELECT count(*) FROM client_assertions) + (SELECT count(*) FROM idempotency_keys) + (SELECT count(*) FROM sms_budget)
	+ (SELECT count(*) FROM outbox WHERE type = 'purge-me')`

func (e *mfaEnv) left(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.su.QueryRowContext(t.Context(), purgeLeft).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestPurgeOverlappingLeaders runs four purges at once over many batches: none fails, nothing is
// left, and nothing else is taken.
func TestPurgeOverlappingLeaders(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	live := e.login(t, "web")
	e.exec(t, purgeSeed, 1200, e.accountID)
	if n := e.left(t); n < 1200*10 {
		t.Fatalf("%d rows seeded", n)
	}
	p := e.purge(t, defaultWindows)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := p.Run(context.Background()); err != nil {
				t.Errorf("Run: %v", err)
			}
		})
	}
	wg.Wait()
	// A run skips the rows another holds, so the last leader standing may leave some.
	if err := p.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.left(t); n != 0 {
		t.Errorf("%d rows are left", n)
	}
	if _, err := e.byCookie(t, live.Refresh, webOrigin); err != nil {
		t.Errorf("a live session after the purge: %v", err)
	}
}

// TestPurgeBesideRequests runs purges beside registrations that expire, sign-ins, refreshes and
// sign-outs. The horizons are next to nothing, so the purges take rows as soon as a request closes
// them. Nothing fails, so nothing deadlocks and the lock order holds (G-5), and live sessions stay.
// One expiry runs: a second could list an account that the purge removes before it is locked, which
// a real horizon, an hour at least, rules out.
func TestPurgeBesideRequests(t *testing.T) {
	t.Parallel()
	e := newRefreshEnv(t)
	expiry, err := app.NewFlowExpiry(app.FlowExpiryDeps{Metrics: e.metrics, UnitOfWork: e.uow, Accounts: e.repo, Flows: e.flows, Expiring: e.flows,
		Outbox: postgres.NewOutbox(e.db, system.UUIDv7{}), Audit: e.audit}, 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Nanosecond
	p := e.purge(t, app.PurgeWindows{ExpiredRegistrations: now, ClosedChallenges: now, EndedSessions: now, IdempotencyKeys: now, PublishedOutbox: now})
	const rounds, expiring = 15, 100

	stop := make(chan struct{})
	var jobs, requests sync.WaitGroup
	for name, run := range map[string]func(context.Context) error{"purge 1": p.Run, "purge 2": p.Run, "expiry": expiry.Run} {
		jobs.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := run(context.Background()); err != nil {
					t.Errorf("%s: %v", name, err)
					return
				}
			}
		})
	}
	requests.Go(func() { // registrations that have expired, for the expiry and then the purge
		ids := system.UUIDv7{}
		for range expiring {
			id := ids.New()
			if err := e.uow.Do(context.Background(), func(ctx context.Context) error {
				if err := e.repo.Create(ctx, account.NewAccount{ID: id, DisplayName: "Ada", Locale: "en-GB", RegisteredVia: "expiring",
					Identifiers: []account.NewIdentifier{{ID: ids.New(), Type: "email", Value: id.String() + "@example.org"}},
					Password:    &account.PasswordCredential{Hash: "phc:x", PepperKID: "1"}, Roles: []string{"member"}, GrantedBy: "system"}); err != nil {
					return err
				}
				if _, err := e.repo.GetForUpdate(ctx, id); err != nil {
					return err
				}
				return e.flows.Open(ctx, flow.NewFlow{ID: ids.New(), Kind: flow.KindRegistration, AccountID: id, ClientID: "web",
					HandleHash: id[:], State: flow.RegistrationState{PendingTypes: []string{"email"}}, ExpiresAt: time.Now().Add(-time.Second)})
			}); err != nil {
				t.Errorf("register: %v", err)
			}
		}
	})
	live := make([]session.Secret, 3)
	for i := range live {
		live[i] = e.login(t, "web").Refresh
		requests.Go(func() {
			for range rounds {
				res, err := e.refresh.Refresh(context.Background(), app.RefreshCommand{Token: live[i], Transport: app.RefreshByCookie, Origin: webOrigin, IP: mfaIP})
				if err != nil {
					t.Errorf("refresh: %v", err)
					return
				}
				live[i] = res.Refresh
			}
		})
		requests.Go(func() {
			for range rounds {
				res, err := e.signIn.Password(context.Background(), app.SignInPassword{ClientID: "web", Type: "email", Value: refreshEmail,
					Password: flow.Secret(mfaPassword), IP: mfaIP})
				if err != nil {
					t.Errorf("sign-in: %v", err)
					continue
				}
				if err := e.uow.Do(context.Background(), func(ctx context.Context) error {
					if _, err := e.sessions.LockSession(ctx, e.user.ID, res.Tokens.SessionID); err != nil {
						return err
					}
					_, err := e.sessions.Revoke(ctx, res.Tokens.SessionID, session.RevokeSignedOut)
					return err
				}); err != nil {
					t.Errorf("sign-out: %v", err)
				}
			}
		})
	}
	requests.Wait()
	close(stop)
	jobs.Wait()
	if t.Failed() {
		return
	}
	for _, job := range []func(context.Context) error{expiry.Run, p.Run} { // what the last rounds left
		if err := job(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	var left, sessions, expired int
	if err := e.su.QueryRowContext(t.Context(), `SELECT (SELECT count(*) FROM accounts WHERE registered_via = 'expiring'),
		(SELECT count(*) FROM sessions), (SELECT count(*) FROM outbox WHERE type = 'account.registration_expired')`).
		Scan(&left, &sessions, &expired); err != nil {
		t.Fatal(err)
	}
	if left != 0 || sessions != len(live) || expired != expiring {
		t.Errorf("%d expiring accounts, %d sessions, %d expiry events; want 0, %d, %d", left, sessions, expired, len(live), expiring)
	}
	for _, tok := range live {
		if _, err := e.byCookie(t, tok, webOrigin); err != nil {
			t.Errorf("a live session after the purges: %v", err)
		}
	}
}

// TestPurgeKeepsResend checks that a registration whose code expired long ago, by the measure of
// closed_challenges, can still have another one sent: the purge keeps the challenges of an open
// flow (TDD-01 §5), and takes them once the flow has closed.
func TestPurgeKeepsResend(t *testing.T) {
	t.Parallel()
	e := newCompleteEnv(t)
	r := e.start(t, "web", "slow@example.org")
	e.exec(t, `UPDATE challenges SET created_at = now() - interval '3 hours', expires_at = now() - interval '2 hours',
		closed_at = now() - interval '2 hours', secret = NULL WHERE flow_id = ?`, r.flowID)
	e.exec(t, "UPDATE challenge_sends SET sent_at = now() - interval '3 hours'")
	short := defaultWindows
	short.ClosedChallenges = time.Hour
	p := e.purge(t, short)
	challenges := func(want int) {
		t.Helper()
		if err := p.Run(t.Context()); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := e.su.QueryRowContext(t.Context(), "SELECT count(*) FROM challenges").Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Errorf("%d challenges after the purge, want %d", n, want)
		}
	}
	challenges(1)
	if err := e.reg.Resend(t.Context(), app.ResendRegistration{FlowID: r.flowID, Handle: r.handle, IdentifierType: "email", IP: mfaIP}); err != nil {
		t.Fatalf("resend after the purge: %v", err)
	}
	challenges(2)
	e.exec(t, "UPDATE flows SET completed_at = now() WHERE id = ?", r.flowID)
	challenges(1) // the new one is not old enough
}

// TestPurgeClosedAccounts: the purge deletes an account that a service closed while pending, whose
// flow and status AccountControl.Close must therefore end in one transaction, and keeps one closed
// after it was active.
func TestPurgeClosedAccounts(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	pending := e.invite(t, "web", inviteEmail)
	e.closeAccount(t, pending)
	e.closeAccount(t, e.accountID)
	short := defaultWindows
	short.ExpiredRegistrations = time.Nanosecond
	if err := e.purge(t, short).Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, "SELECT count(*) FROM accounts WHERE id = ?", pending); n != 0 {
		t.Error("the account closed while pending is left")
	}
	if n := e.count(t, "SELECT count(*) FROM accounts WHERE id = ?", e.accountID); n != 1 {
		t.Error("the account closed while active is gone")
	}
}

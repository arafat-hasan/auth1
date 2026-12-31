package ops_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/session"
	"github.com/arafat-hasan/auth1/internal/ops"
)

func newSessions(t *testing.T, e *opsEnv, audit app.AuditWriter, batch int) *ops.Sessions {
	t.Helper()
	return newSessionsSettle(t, e, audit, batch, 10*time.Second)
}

// newSessionsSettle is newSessions with another wait for the transactions from before the run.
func newSessionsSettle(t *testing.T, e *opsEnv, audit app.AuditWriter, batch int, settle time.Duration) *ops.Sessions {
	t.Helper()
	s, err := ops.NewSessions(postgres.NewOperatorSessions(e.db), e.uow, e.outbox, audit, batch, settle)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// live counts the live sessions, of one account or (uuid.Nil) of all.
func (e *opsEnv) live(t *testing.T, id uuid.UUID) int {
	t.Helper()
	return e.count(t, "SELECT count(*) FROM sessions WHERE revoked_at IS NULL AND (account_id = ?0 OR ?0 = '00000000-0000-0000-0000-000000000000')", id)
}

// revokedEvents returns the data of the account.sessions_revoked events of the account.
func (e *opsEnv) revokedEvents(t *testing.T, id uuid.UUID) []app.SessionsRevoked {
	t.Helper()
	var out []app.SessionsRevoked
	for _, body := range e.strings(t, "SELECT body::text FROM outbox WHERE destination = 'event' AND type = 'account.sessions_revoked' AND subject = ?", id) {
		var d app.SessionsRevoked
		if err := json.Unmarshal([]byte(body), &d); err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

// checkVersions fails when an account's events skip or repeat a version, or run past its own.
func (e *opsEnv) checkVersions(t *testing.T) {
	t.Helper()
	if n := e.count(t, `SELECT count(*) FROM outbox o JOIN accounts a ON a.id = o.subject
		WHERE o.destination = 'event' AND o.account_version > a.version`); n != 0 {
		t.Errorf("%d events are past their account's version", n)
	}
	if n := e.count(t, `SELECT count(*) FROM (SELECT 1 FROM outbox WHERE destination = 'event'
		GROUP BY subject, account_version HAVING count(*) > 1) d`); n != 0 {
		t.Errorf("%d event versions repeat", n)
	}
}

func TestSessionsRevokeAll(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	var ids []uuid.UUID
	for range 5 {
		id := e.someone(t)
		e.session(t, id)
		e.session(t, id)
		ids = append(ids, id)
	}
	quiet := e.someone(t) // no session
	ended := e.someone(t) // an expired one alone
	expired, _ := e.session(t, ended)
	e.exec(t, "UPDATE sessions SET idle_expires_at = now() - interval '1 hour' WHERE id = ?", expired)
	versions := map[uuid.UUID]int{}
	for _, id := range append(slices.Clone(ids), quiet, ended) {
		versions[id] = e.version(t, id)
	}

	s := newSessions(t, e, e.audit, 2)
	got, err := s.RevokeAll(t.Context(), "alice")
	if err != nil || got != (ops.Revoked{Accounts: 5, Sessions: 10}) {
		t.Fatalf("RevokeAll = %+v, %v; want 5 accounts and 10 sessions", got, err)
	}
	for _, id := range ids {
		if n := e.live(t, id); n != 0 {
			t.Errorf("%s has %d live sessions", id, n)
		}
		if v := e.version(t, id); v != versions[id]+1 {
			t.Errorf("version %d, was %d; want one event's step", v, versions[id])
		}
		want := app.SessionsRevoked{AccountID: id, Reason: session.RevokeOperator, Count: 2, Actor: app.EventActor{Kind: app.ActorOperator, ID: "alice"}}
		if ev := e.revokedEvents(t, id); len(ev) != 1 || ev[0] != want {
			t.Errorf("events = %+v, want %+v", ev, want)
		}
	}
	for _, id := range []uuid.UUID{quiet, ended} {
		if v := e.version(t, id); v != versions[id] || len(e.revokedEvents(t, id)) != 0 {
			t.Errorf("an account without a live session was touched: version %d, was %d", v, versions[id])
		}
	}
	if n := e.count(t, "SELECT count(*) FROM sessions WHERE revoke_reason = 'operator'"); n != 10 {
		t.Errorf("%d sessions revoked for reason operator, want 10", n)
	}
	all := e.audits(t)
	if len(all) != 6 {
		t.Fatalf("%d audit rows, want one per account and one for the run: %+v", len(all), all)
	}
	for _, a := range all[:5] {
		if a.Action != "sessions.revoke_all" || a.Account == uuid.Nil || a.Details["sessions"] != 2.0 {
			t.Errorf("audit = %+v", a)
		}
	}
	if a := e.lastAudit(t, "sessions.revoke_all", app.OutcomeSuccess); a.Account != uuid.Nil || a.Details["accounts"] != 5.0 || a.Details["sessions"] != 10.0 {
		t.Errorf("the run's audit = %+v", a)
	}

	// Again: nothing left, no event, no version moved, one more audit row.
	if got, err := s.RevokeAll(t.Context(), "alice"); err != nil || got != (ops.Revoked{}) {
		t.Errorf("again: RevokeAll = %+v, %v; want nothing", got, err)
	}
	if n := e.version(t, ids[0]); n != versions[ids[0]]+1 {
		t.Errorf("the second run moved a version to %d", n)
	}
	e.checkVersions(t)
}

// cancelAudit cancels the run after its nth entry.
type cancelAudit struct {
	app.AuditWriter
	n      int
	cancel context.CancelFunc
}

func (a *cancelAudit) Write(ctx context.Context, entry app.AuditEntry) error {
	err := a.AuditWriter.Write(ctx, entry)
	if a.n--; a.n == 0 {
		a.cancel()
	}
	return err
}

func TestSessionsRevokeAllInterrupted(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	for range 6 {
		e.session(t, e.someone(t))
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// Cancelled in the second batch of two, which rolls back whole.
	got, err := newSessions(t, e, &cancelAudit{AuditWriter: e.audit, n: 3, cancel: cancel}, 2).RevokeAll(ctx, "alice")
	if !errors.Is(err, context.Canceled) || got != (ops.Revoked{Accounts: 2, Sessions: 2}) {
		t.Fatalf("RevokeAll = %+v, %v; want the first batch and context.Canceled", got, err)
	}
	if n := e.live(t, uuid.Nil); n != 4 {
		t.Errorf("%d live sessions, want 4", n)
	}
	if a := e.lastAudit(t, "sessions.revoke_all", app.OutcomeFailure); a.Details["reason"] != "interrupted" || a.Details["accounts"] != 2.0 {
		t.Errorf("the run's audit = %+v", a)
	}
	if got, err := newSessions(t, e, e.audit, 2).RevokeAll(t.Context(), "alice"); err != nil || got != (ops.Revoked{Accounts: 4, Sessions: 4}) {
		t.Errorf("second run: RevokeAll = %+v, %v; want the other four", got, err)
	}
	if n := e.live(t, uuid.Nil); n != 0 {
		t.Errorf("%d live sessions after the second run", n)
	}
	e.checkVersions(t)
}

// TestSessionsRevokeAllLive runs beside sign-ins, refreshes and profile changes.
func TestSessionsRevokeAllLive(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	type signedIn struct {
		account, session uuid.UUID
		hash             []byte
	}
	var before []signedIn
	for range 12 {
		id := e.someone(t)
		sid, hash := e.session(t, id)
		before = append(before, signedIn{id, sid, hash})
	}
	locale := "en"
	ctx, stop := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	traffic := func(fn func(s signedIn) error) {
		wg.Go(func() {
			for i := 0; ctx.Err() == nil; i++ {
				if err := fn(before[i%len(before)]); err != nil && ctx.Err() == nil {
					t.Errorf("a request failed beside the run: %v", err)
					return
				}
			}
		})
	}
	traffic(func(s signedIn) error { // sign-in
		return e.uow.Do(t.Context(), func(ctx context.Context) error {
			if _, err := e.accounts.GetForUpdate(ctx, s.account); err != nil {
				return err
			}
			id := uuid.Must(uuid.NewV7())
			return e.sessions.Create(ctx, session.NewSession{ID: id, AccountID: s.account, ClientID: "web", AMR: []string{"pwd"},
				AuthTime: time.Now(), IdleTTL: time.Hour, AbsoluteTTL: time.Hour}, crypto.SHA256(id[:]))
		})
	})
	traffic(func(s signedIn) error { // refresh: locks the session, then reads its token
		return e.uow.Do(t.Context(), func(ctx context.Context) error {
			_, _, err := e.sessions.FindToken(ctx, s.hash, time.Minute)
			return err
		})
	})
	traffic(func(s signedIn) error { // a profile change, with its event
		return e.uow.Do(t.Context(), func(ctx context.Context) error {
			if _, err := e.accounts.GetForUpdate(ctx, s.account); err != nil {
				return err
			}
			if err := e.accounts.SetProfile(ctx, s.account, account.ProfileChange{Locale: &locale}); err != nil {
				return err
			}
			return e.outbox.Event(ctx, app.EventProfileUpdated, s.account, map[string]any{})
		})
	})
	time.Sleep(50 * time.Millisecond)
	cutoff, err := postgres.NewOperatorSessions(e.db).Now(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got, err := newSessions(t, e, e.audit, 3).RevokeAll(t.Context(), "alice")
	time.Sleep(20 * time.Millisecond)
	stop()
	wg.Wait()
	if err != nil || got.Sessions < len(before) {
		t.Fatalf("RevokeAll = %+v, %v", got, err)
	}
	if n := e.count(t, "SELECT count(*) FROM sessions WHERE revoked_at IS NULL AND created_at <= ?", cutoff); n != 0 {
		t.Errorf("%d sessions from before the run are live", n)
	}
	if e.live(t, uuid.Nil) == 0 {
		t.Error("the run also revoked the sign-ins that followed it")
	}
	e.checkVersions(t)
}

// TestSessionsRevokeBatchCutoff leaves a session created after the cut-off, of the same account and of
// another.
func TestSessionsRevokeBatchCutoff(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	both, later := e.someone(t), e.someone(t)
	was, _ := e.session(t, both)
	store := postgres.NewOperatorSessions(e.db)
	before, err := store.Now(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	e.session(t, both)
	e.session(t, later)
	e.do(t, func(ctx context.Context) error {
		got, _, err := store.RevokeBatch(ctx, before, uuid.Nil, 10)
		if err == nil && !slices.Equal(got, []app.RevokedSessions{{AccountID: both, Count: 1}}) {
			t.Errorf("RevokeBatch = %+v, want the one session from before", got)
		}
		return err
	})
	if e.live(t, both) != 1 || e.live(t, later) != 1 {
		t.Errorf("%d and %d live sessions, want the later ones", e.live(t, both), e.live(t, later))
	}
	if n := e.count(t, "SELECT count(*) FROM sessions WHERE id = ? AND revoked_at IS NOT NULL", was); n != 1 {
		t.Error("the session from before is live")
	}
}

// openSignIn begins a sign-in of the account and commits it when the returned function is called.
func (e *opsEnv) openSignIn(t *testing.T, accountID uuid.UUID) (commit func()) {
	t.Helper()
	created, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- e.uow.Do(context.WithoutCancel(t.Context()), func(ctx context.Context) error {
			defer close(created)
			if _, err := e.accounts.GetForUpdate(ctx, accountID); err != nil {
				return err
			}
			id := uuid.Must(uuid.NewV7())
			if err := e.sessions.Create(ctx, session.NewSession{ID: id, AccountID: accountID, ClientID: "web", AMR: []string{"pwd"},
				AuthTime: time.Now(), IdleTTL: time.Hour, AbsoluteTTL: time.Hour}, crypto.SHA256(id[:])); err != nil {
				return err
			}
			created <- struct{}{}
			<-release
			return nil
		})
	}()
	<-created
	commit = sync.OnceFunc(func() {
		close(release)
		if err := <-done; err != nil {
			t.Errorf("the sign-in failed: %v", err)
		}
	})
	t.Cleanup(commit)
	return commit
}

// TestSessionsRevokeAllOpenSignIn has a sign-in that began before the run and commits once the run has
// passed its account.
func TestSessionsRevokeAllOpenSignIn(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	slow, other := e.someone(t), e.someone(t)
	e.session(t, other)
	commit := e.openSignIn(t, slow)
	type result struct {
		got ops.Revoked
		err error
	}
	done := make(chan result, 1)
	s := newSessions(t, e, e.audit, 2)
	go func() {
		got, err := s.RevokeAll(t.Context(), "alice")
		done <- result{got, err}
	}()
	for deadline := time.Now().Add(5 * time.Second); e.live(t, other) != 0 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // past an empty pass
	commit()
	if r := <-done; r.err != nil || r.got != (ops.Revoked{Accounts: 2, Sessions: 2}) {
		t.Errorf("RevokeAll = %+v, %v; want the open sign-in's session too", r.got, r.err)
	}
	if n := e.live(t, uuid.Nil); n != 0 {
		t.Errorf("%d live sessions, want none from before the run", n)
	}
}

// TestSessionsRevokeAllStuckTransaction gives up waiting, having revoked what it could see.
func TestSessionsRevokeAllStuckTransaction(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	stuck, other := e.someone(t), e.someone(t)
	e.session(t, other)
	e.openSignIn(t, stuck)
	got, err := newSessionsSettle(t, e, e.audit, 2, 100*time.Millisecond).RevokeAll(t.Context(), "alice")
	if !errors.Is(err, ops.ErrOpenTransaction) || got != (ops.Revoked{Accounts: 1, Sessions: 1}) {
		t.Errorf("RevokeAll = %+v, %v; want the other session and ErrOpenTransaction", got, err)
	}
	if a := e.lastAudit(t, "sessions.revoke_all", app.OutcomeFailure); a.Details["reason"] != "a transaction from before the run is open" {
		t.Errorf("audit = %+v", a)
	}
}

func TestSessionsRevokeAccount(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	id, other := e.someone(t), e.someone(t)
	e.session(t, id)
	e.session(t, id)
	e.session(t, other)
	s := newSessions(t, e, e.audit, 2)
	for i, want := range []int{2, 0} {
		if n, err := s.RevokeAccount(t.Context(), "alice", id); err != nil || n != want {
			t.Fatalf("run %d: RevokeAccount = %d, %v; want %d", i, n, err, want)
		}
		if a := e.lastAudit(t, "sessions.revoke_all", app.OutcomeSuccess); a.Account != id || a.Details["sessions"] != float64(want) {
			t.Errorf("audit = %+v", a)
		}
	}
	if len(e.revokedEvents(t, id)) != 1 || e.live(t, other) != 1 {
		t.Errorf("%d events, %d live sessions of another account; want 1 and 1", len(e.revokedEvents(t, id)), e.live(t, other))
	}
	unknown := uuid.New()
	if _, err := s.RevokeAccount(t.Context(), "alice", unknown); !errors.Is(err, app.ErrAccountUnknown) {
		t.Errorf("unknown account: %v", err)
	}
	if a := e.lastAudit(t, "sessions.revoke_all", app.OutcomeFailure); a.Details["reason"] != "no such account" {
		t.Errorf("audit = %+v", a)
	}
	e.checkVersions(t)
}

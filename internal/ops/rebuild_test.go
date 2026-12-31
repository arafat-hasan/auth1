package ops_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/ops"
)

// indexColumns are the blind-index columns a rebuild covers.
var indexColumns = []string{"challenge_sends.target_bidx", "challenges.target_bidx", "identifiers.value_bidx"}

// TestEveryBlindIndexCovered fails when a migration adds a blind-index column: rebuild it too.
func TestEveryBlindIndexCovered(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	got := e.strings(t, `SELECT c.relname || '.' || a.attname FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition AND a.attname LIKE '%bidx%'`)
	if diff := cmp.Diff(indexColumns, got); diff != "" {
		t.Errorf("blind-index columns (-covered +schema):\n%s", diff)
	}
}

// indexes reads every blind index as "<table>.<column> <row> <hex>", sorted.
func (e *opsEnv) indexes(t *testing.T) []string {
	t.Helper()
	return e.strings(t, `
		SELECT 'identifiers ' || id || ' ' || encode(value_bidx, 'hex') FROM identifiers
		UNION ALL SELECT 'challenges ' || id || ' ' || encode(target_bidx, 'hex') FROM challenges
		UNION ALL SELECT 'sends ' || challenge_id || ' ' || send || ' ' || encode(target_bidx, 'hex') FROM challenge_sends`)
}

// newRebuild is the command on a pool of its own, with the service (e.db) stopped, under bidx.
func newRebuild(t *testing.T, e *opsEnv, bidx app.BlindIndex, audit func(app.AuditWriter) app.AuditWriter) *ops.Indexes {
	t.Helper()
	if err := e.db.Close(); err != nil {
		t.Fatal(err)
	}
	// The server ends a closed connection's backend a moment later.
	for deadline := time.Now().Add(5 * time.Second); e.count(t, "SELECT count(*) FROM pg_stat_activity WHERE usename = 'auth1_app' AND datname = current_database()") > 0; {
		if time.Now().After(deadline) {
			t.Fatal("the service's connections stay open")
		}
		time.Sleep(5 * time.Millisecond)
	}
	db := openAs(t, e.appDSN)
	var w app.AuditWriter = postgres.NewAudit(db)
	if audit != nil {
		w = audit(w)
	}
	x, err := ops.NewIndexes(postgres.NewOperatorIndexes(db, e.fc, bidx), postgres.NewUnitOfWork(db, 5*time.Second, noop.NewTracerProvider()), w)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// restart opens the service's pool again, under the blind-index key bidx.
func (e *opsEnv) restart(t *testing.T, bidx *crypto.BlindIndex) {
	t.Helper()
	e.db = openAs(t, e.appDSN)
	e.uow = postgres.NewUnitOfWork(e.db, 5*time.Second, noop.NewTracerProvider())
	e.replica = e.withKeys(e.fc, bidx)
}

// find returns the accounts whose verified email is value, as the directory search does.
func (e *opsEnv) find(t *testing.T, value string) []uuid.UUID {
	t.Helper()
	i, err := e.accounts.FindVerified(t.Context(), "email", value)
	if err != nil {
		t.Fatal(err)
	}
	return []uuid.UUID{i.AccountID}
}

// fillIndexes gives a new account, whose email it returns, a challenge to its identifier, one to a
// new email and one to a new phone, each sent once.
func (e *opsEnv) fillIndexes(t *testing.T) (id uuid.UUID, email string) {
	t.Helper()
	id = e.someone(t)
	email = e.plaintexts(t, e.fc)["identifiers.value "+e.strings(t, "SELECT id::text FROM identifiers WHERE account_id = ?", id)[0]]
	identifier := uuid.MustParse(e.strings(t, "SELECT id::text FROM identifiers WHERE account_id = ?", id)[0])
	e.do(t, func(ctx context.Context) error {
		if _, err := e.accounts.GetForUpdate(ctx, id); err != nil {
			return err
		}
		for _, c := range []struct {
			kind          flow.Kind
			state         flow.State
			purpose       flow.Purpose
			method        flow.Method
			identifier    *uuid.UUID
			target, value string
		}{
			{flow.KindSignIn, flow.SignInState{FirstFactor: flow.FirstFactorSMS, Step: flow.StepFirstFactor}, flow.PurposeSignIn, flow.MethodEmailCode, &identifier, "email", email},
			{flow.KindEmailChange, flow.EmailChangeState{ConfirmOld: flow.ConfirmOldNotify}, flow.PurposeEmailChangeNew, flow.MethodEmailLink, nil, "email", "new-" + email},
			{flow.KindPhoneChange, flow.PhoneChangeState{}, flow.PurposePhoneChange, flow.MethodSMSOTP, nil, "phone", "+447700900123"},
		} {
			f := flow.NewFlow{ID: uuid.Must(uuid.NewV7()), Kind: c.kind, AccountID: id, ClientID: "web", State: c.state, ExpiresAt: time.Now().Add(time.Hour)}
			f.HandleHash = crypto.SHA256(f.ID[:])
			if err := e.flows.Open(ctx, f); err != nil {
				return err
			}
			ch := uuid.Must(uuid.NewV7())
			if err := e.flows.OpenChallenge(ctx, flow.NewChallengeRecord{ID: ch, FlowID: f.ID, Purpose: c.purpose, Method: c.method, IdentifierID: c.identifier,
				TargetType: c.target, TargetValue: c.value, SecretMAC: crypto.SHA256(ch[:]), Secret: flow.Secret("s"), MaxAttempts: 5, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				return err
			}
		}
		return nil
	})
	e.exec(t, `INSERT INTO challenge_sends (challenge_id, send, target_bidx, sent_at)
		SELECT c.id, 1, c.target_bidx, now() FROM challenges c JOIN flows f ON f.id = c.flow_id WHERE f.account_id = ?`, id)
	return id, email
}

func TestRebuildIndexes(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	id, email := e.fillIndexes(t)
	other, otherEmail := e.fillIndexes(t)
	// A replaced address, whose index is not unique, and the bootstrap job's keys beside a caller's.
	e.exec(t, "UPDATE identifiers SET retired_at = now() WHERE account_id = ?", other)
	third := e.account(t, otherEmail)
	e.exec(t, `INSERT INTO idempotency_keys (caller, key, request_hash, created_at) VALUES
		('system', 'bootstrap:00ff', '', now()), ('mesh:orders', 'bootstrap:00ff', '', now())`)
	// And one that a replica under the new key wrote, which the job still finds.
	fresh, err := e.newIndex.Compute("email", []byte(email))
	if err != nil {
		t.Fatal(err)
	}
	freshKey := "bootstrap:" + hex.EncodeToString(fresh)
	e.exec(t, "INSERT INTO idempotency_keys (caller, key, request_hash, created_at) VALUES ('system', ?, '', now())", freshKey)
	versions := e.strings(t, "SELECT id || ' ' || version FROM accounts")
	plain := e.plaintexts(t, e.fc)

	x := newRebuild(t, e, e.newIndex, nil)
	got, err := x.Rebuild(t.Context(), "alice")
	if want := (app.RebuiltIndexes{Identifiers: 3, Challenges: 6, Sends: 6, BootstrapKeys: 1}); err != nil || got != want {
		t.Fatalf("Rebuild = %+v, %v; want %+v", got, err, want)
	}
	rebuilt := e.indexes(t)
	for _, v := range []struct{ kind, value string }{{"email", email}, {"email", "new-" + email}, {"email", otherEmail}, {"phone", "+447700900123"}} {
		was, _ := e.oldIndex.Compute(v.kind, []byte(v.value))
		now, _ := e.newIndex.Compute(v.kind, []byte(v.value))
		if !slices.ContainsFunc(rebuilt, func(s string) bool { return strings.HasSuffix(s, hex.EncodeToString(now)) }) {
			t.Errorf("no index of %s under the new key", v.value)
		}
		if slices.ContainsFunc(rebuilt, func(s string) bool { return strings.HasSuffix(s, hex.EncodeToString(was)) }) {
			t.Errorf("an index of %s under the old key is left", v.value)
		}
	}
	if n := e.count(t, "SELECT count(*) FROM challenge_sends s JOIN challenges c ON c.id = s.challenge_id WHERE s.target_bidx <> c.target_bidx"); n != 0 {
		t.Errorf("%d sends have another index than their challenge", n)
	}
	if diff := cmp.Diff([]string{"mesh:orders bootstrap:00ff", "system " + freshKey}, e.strings(t, "SELECT caller || ' ' || key FROM idempotency_keys")); diff != "" {
		t.Errorf("idempotency keys (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(versions, e.strings(t, "SELECT id || ' ' || version FROM accounts")); diff != "" {
		t.Errorf("versions moved (-before +after):\n%s", diff)
	}
	if diff := cmp.Diff(plain, e.plaintexts(t, e.fc)); diff != "" {
		t.Errorf("values changed (-before +after):\n%s", diff)
	}
	if a := e.lastAudit(t, "crypto.rebuild_bidx", app.OutcomeSuccess); a.Details["identifiers"] != 3.0 || a.Details["challenges"] != 6.0 {
		t.Errorf("audit = %+v", a)
	}

	// Again: nothing changes.
	if got, err := x.Rebuild(t.Context(), "alice"); err != nil || got != (app.RebuiltIndexes{}) {
		t.Errorf("again: Rebuild = %+v, %v; want nothing", got, err)
	}
	if diff := cmp.Diff(rebuilt, e.indexes(t)); diff != "" {
		t.Errorf("the second run changed indexes (-first +second):\n%s", diff)
	}

	// The service, started again with the new key: lookups find, and uniqueness holds (I-1).
	e.restart(t, e.newIndex)
	if got := e.find(t, email); !slices.Equal(got, []uuid.UUID{id}) {
		t.Errorf("find %s = %v, want %s", email, got, id)
	}
	if got := e.find(t, otherEmail); !slices.Equal(got, []uuid.UUID{third}) {
		t.Errorf("find %s = %v, want %s", otherEmail, got, third)
	}
	// So do the send limits, the cooldown and a resume (TDD-07 §5, TDD-02 §4).
	e.exec(t, "UPDATE challenges SET closed_at = now(), secret = NULL, attempts = max_attempts WHERE purpose = 'phone_change'")
	e.exec(t, "UPDATE flows SET kind = 'registration', state = '{\"pending_types\": [\"email\"]}' WHERE account_id = ? AND kind = 'sign_in'", id)
	e.exec(t, "UPDATE challenges c SET purpose = 'resume' FROM flows f WHERE f.id = c.flow_id AND f.kind = 'registration'")
	e.do(t, func(ctx context.Context) error {
		n, err := e.flows.SendCounts(ctx, "email", email, app.SendWindows{Short: time.Hour, Long: 24 * time.Hour})
		if err == nil && n.Long != 1 {
			t.Errorf("the send limit counts %d sends to %s, want 1", n.Long, email)
		}
		return err
	})
	if closed, err := e.flows.ExhaustedSince(t.Context(), "phone", "+447700900123", time.Hour); err != nil || closed == nil {
		t.Errorf("ExhaustedSince = %v, %v; want the exhausted challenge", closed, err)
	}
	if c, err := e.flows.ResumeCandidates(t.Context(), "email", email, 5); err != nil || len(c) != 1 {
		t.Errorf("ResumeCandidates = %d, %v; want the open one", len(c), err)
	}
	if r, err := e.flows.Resumable(t.Context(), "email", email, 5); err != nil || len(r) != 1 {
		t.Errorf("Resumable = %d, %v; want the open registration", len(r), err)
	}
	err = e.uow.Do(t.Context(), func(ctx context.Context) error {
		return e.accounts.Create(ctx, account.NewAccount{ID: uuid.Must(uuid.NewV7()), DisplayName: "Eve", Locale: "en", RegisteredVia: "web",
			Identifiers: []account.NewIdentifier{{ID: uuid.Must(uuid.NewV7()), Type: "email", Value: email, Verified: true}},
			Roles:       []string{"user"}, GrantedBy: "system"})
	})
	if err == nil {
		t.Errorf("a second account verified %s", email)
	}
}

func TestRebuildIndexesInterrupted(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	for range 3 {
		e.fillIndexes(t)
	}
	before := e.indexes(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	n := 0
	stop := indexFunc(func(idType string, value []byte) ([]byte, error) {
		if n++; n == 5 { // past the identifiers, in the challenges
			cancel()
		}
		return e.newIndex.Compute(idType, value)
	})
	if _, err := newRebuild(t, e, stop, nil).Rebuild(ctx, "alice"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Rebuild = %v, want context.Canceled", err)
	}
	if diff := cmp.Diff(before, e.indexes(t)); diff != "" {
		t.Errorf("an interrupted run changed indexes (-before +after):\n%s", diff)
	}
	if a := e.lastAudit(t, "crypto.rebuild_bidx", app.OutcomeFailure); a.Details["reason"] != "interrupted" {
		t.Errorf("audit = %+v", a)
	}
}

// TestRebuildExcludesWriters checks that a replica started after the check cannot write an index until
// the rebuild ends.
func TestRebuildExcludesWriters(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	newRebuild(t, e, e.newIndex, nil) // stops the service
	e.db = openAs(t, e.appDSN)
	store := postgres.NewOperatorIndexes(e.db, e.fc, e.newIndex)
	e.uow = postgres.NewUnitOfWork(e.db, 5*time.Second, noop.NewTracerProvider())
	// write takes the lock of an INSERT, UPDATE or DELETE.
	write := func(table string) error {
		tx, err := e.su.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		_, err = tx.ExecContext(t.Context(), "LOCK TABLE "+table+" IN ROW EXCLUSIVE MODE NOWAIT")
		return err
	}
	tables := []string{"identifiers", "challenges", "challenge_sends", "idempotency_keys"}
	e.do(t, func(ctx context.Context) error {
		if _, err := store.Rebuild(ctx); err != nil {
			return err
		}
		for _, table := range tables {
			var refused *pgconn.PgError
			if err := write(table); !errors.As(err, &refused) || refused.Code != "55P03" {
				t.Errorf("a write to %s during the rebuild = %v, want it locked out", table, err)
			}
		}
		return nil
	})
	for _, table := range tables {
		if err := write(table); err != nil {
			t.Errorf("a write to %s after the rebuild = %v", table, err)
		}
	}
}

// TestRebuildManyTargets rebuilds more challenges to a new address than one page holds.
func TestRebuildManyTargets(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	const rows = 501
	id := e.someone(t)
	e.do(t, func(ctx context.Context) error {
		if _, err := e.accounts.GetForUpdate(ctx, id); err != nil {
			return err
		}
		f := flow.NewFlow{ID: uuid.Must(uuid.NewV7()), Kind: flow.KindPhoneChange, AccountID: id, ClientID: "web",
			HandleHash: crypto.SHA256(id[:]), State: flow.PhoneChangeState{}, ExpiresAt: time.Now().Add(time.Hour)}
		if err := e.flows.Open(ctx, f); err != nil {
			return err
		}
		for range rows {
			ch := uuid.Must(uuid.NewV7())
			if err := e.flows.OpenChallenge(ctx, flow.NewChallengeRecord{ID: ch, FlowID: f.ID, Purpose: flow.PurposePhoneChange, Method: flow.MethodSMSOTP,
				TargetType: "phone", TargetValue: "+447700900123", SecretMAC: crypto.SHA256(ch[:]), Secret: flow.Secret("s"), MaxAttempts: 5,
				ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				return err
			}
		}
		return nil
	})
	if got, err := newRebuild(t, e, e.newIndex, nil).Rebuild(t.Context(), "alice"); err != nil || got.Challenges != rows {
		t.Errorf("Rebuild = %+v, %v; want %d challenges", got, err, rows)
	}
}

type indexFunc func(string, []byte) ([]byte, error)

func (f indexFunc) Compute(idType string, value []byte) ([]byte, error) { return f(idType, value) }

func TestRebuildIndexesRefusesRunningService(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	e.fillIndexes(t)
	before := e.indexes(t)
	x := newRebuild(t, e, e.newIndex, nil)
	e.restart(t, e.oldIndex)
	if err := e.db.PingContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Rebuild(t.Context(), "alice"); !errors.Is(err, app.ErrServiceRunning) {
		t.Fatalf("Rebuild = %v, want ErrServiceRunning", err)
	}
	if diff := cmp.Diff(before, e.indexes(t)); diff != "" {
		t.Errorf("a refused run changed indexes (-before +after):\n%s", diff)
	}
	if a := e.lastAudit(t, "crypto.rebuild_bidx", app.OutcomeFailure); a.Details["reason"] != "the service is running" {
		t.Errorf("audit = %+v", a)
	}
}

// TestRebuildIndexesConflict has a service that ran under the new key before the rebuild, where
// somebody registered an address that another account holds under the old key.
func TestRebuildIndexesConflict(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		reverse bool
		between int // accounts between the two, to put them in different batches
	}{
		"new account later":            {},
		"new account first":            {reverse: true},
		"new account in a later batch": {between: 500},
		"old account in a later batch": {reverse: true, between: 500},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newOpsEnv(t)
			first, second := e.oldIndex, e.newIndex
			if tt.reverse {
				first, second = second, first
			}
			e.replica = e.withKeys(e.fc, first)
			e.account(t, "ada@example.org")
			e.do(t, func(ctx context.Context) error {
				for i := range tt.between {
					if err := e.accounts.Create(ctx, account.NewAccount{ID: uuid.Must(uuid.NewV7()), Locale: "en", RegisteredVia: "web",
						Identifiers: []account.NewIdentifier{{ID: uuid.Must(uuid.NewV7()), Type: "email", Value: fmt.Sprintf("filler%d@example.org", i), Verified: true}},
						GrantedBy:   "system"}); err != nil {
						return err
					}
				}
				return nil
			})
			e.replica = e.withKeys(e.fc, second)
			e.account(t, "ada@example.org")
			before := e.indexes(t)
			_, err := newRebuild(t, e, e.newIndex, nil).Rebuild(t.Context(), "alice")
			if !errors.Is(err, app.ErrIndexConflict) || strings.Contains(err.Error(), "ada@") {
				t.Fatalf("Rebuild = %v, want ErrIndexConflict without the value", err)
			}
			for _, id := range []string{e.strings(t, "SELECT min(id::text) FROM identifiers")[0], e.strings(t, "SELECT max(id::text) FROM identifiers")[0]} {
				if !strings.Contains(err.Error(), id) {
					t.Errorf("the error does not name identifier %s: %v", id, err)
				}
			}
			if diff := cmp.Diff(before, e.indexes(t)); diff != "" {
				t.Errorf("a refused run changed indexes:\n%s", diff)
			}
			if a := e.lastAudit(t, "crypto.rebuild_bidx", app.OutcomeFailure); a.Details["reason"] != "two accounts hold one identifier" {
				t.Errorf("audit = %+v", a)
			}
		})
	}
}

// TestRebuildIndexesUnreadable names every value that cannot be opened, in both tables, in one run.
func TestRebuildIndexesUnreadable(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	e.fillIndexes(t)
	e.someone(t)
	e.exec(t, "UPDATE identifiers SET value = '\\x0100'")
	e.exec(t, "UPDATE challenges SET target_value = '\\x0100' WHERE purpose = 'phone_change'")
	before := e.indexes(t)
	_, err := newRebuild(t, e, e.newIndex, nil).Rebuild(t.Context(), "alice")
	if !errors.Is(err, app.ErrIndexUnreadable) {
		t.Fatalf("Rebuild = %v, want ErrIndexUnreadable", err)
	}
	for _, row := range e.strings(t, `SELECT 'identifiers.value ' || id FROM identifiers
		UNION ALL SELECT 'challenges.target_value ' || id FROM challenges WHERE purpose = 'phone_change'`) {
		if !strings.Contains(err.Error(), row) {
			t.Errorf("Rebuild = %v, does not name %s", err, row)
		}
	}
	if diff := cmp.Diff(before, e.indexes(t)); diff != "" {
		t.Errorf("a failed run changed indexes (-before +after):\n%s", diff)
	}
	if a := e.lastAudit(t, "crypto.rebuild_bidx", app.OutcomeFailure); a.Details["reason"] != "values that cannot be opened" {
		t.Errorf("audit = %+v", a)
	}
}

// TestRebuildLockTimeout gives up on a table that somebody else holds.
func TestRebuildLockTimeout(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	x := newRebuild(t, e, e.newIndex, nil)
	tx, err := e.su.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(t.Context(), "LOCK TABLE challenges IN ROW EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var refused *pgconn.PgError
	if _, err := x.Rebuild(ctx, "alice"); !errors.As(err, &refused) || refused.Code != "55P03" {
		t.Errorf("Rebuild = %v, want the lock timeout", err)
	}
}

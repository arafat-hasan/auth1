package ops_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/session"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
)

// rings are the field keyrings of a rotation, under two random keys: before has key 1 alone,
// prepared has key 1 active and key 2 to decrypt, during the reverse, after has key 2 alone.
type rings struct {
	before, prepared, during, after *crypto.FieldCrypto
}

// replica is what one running auth1 has: its repositories under its keys, on the service's pool.
type replica struct {
	fc       *crypto.FieldCrypto
	bidx     *crypto.BlindIndex
	accounts *postgres.Accounts
	sessions *postgres.Sessions
	flows    *postgres.Flows
	keys     *postgres.IdempotencyKeys
	dir      *postgres.Directory
}

// opsEnv is a migrated database, used as auth1_app, with the real adapters. The replica starts with
// field key 1 and the blind-index key oldIndex.
type opsEnv struct {
	replica
	dsn, appDSN        string
	db, su             *bun.DB
	uow                *postgres.UnitOfWork
	audit              *postgres.Audit
	outbox             *postgres.Outbox
	rings              rings
	oldIndex, newIndex *crypto.BlindIndex
	n                  int
}

func randomKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, crypto.KeySize)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func newRings(t *testing.T) rings {
	t.Helper()
	one, two := randomKey(t), randomKey(t)
	parse := func(keys ...string) *crypto.FieldCrypto {
		k, err := crypto.ParseKeyring([]byte("keys:\n"+strings.Join(keys, "")), crypto.StateDecrypt)
		if err != nil {
			t.Fatal(err)
		}
		return crypto.NewFieldCrypto(k)
	}
	key := func(id int, key, state string) string {
		return fmt.Sprintf("  - {id: %d, key: %q, state: %s}\n", id, key, state)
	}
	return rings{before: parse(key(1, one, "active")), prepared: parse(key(1, one, "active"), key(2, two, "decrypt")),
		during: parse(key(1, one, "decrypt"), key(2, two, "active")),
		after:  parse(key(2, two, "active"))}
}

func newIndex(t *testing.T) *crypto.BlindIndex {
	t.Helper()
	k, err := crypto.ParseKey([]byte(randomKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := crypto.NewBlindIndex(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// openAs opens a pool on the test's database as role ("" for the superuser), closed at the end.
func openAs(t *testing.T, dsn string) *bun.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dsn")
	if err := os.WriteFile(path, []byte(dsn), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := postgres.Open(config.Database{DSNFile: config.NewSecretFile(path), MaxConns: 8, AcquireTimeout: 5 * time.Second},
		config.EnvDevelopment)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func newOpsEnv(t *testing.T) *opsEnv {
	t.Helper()
	dsn := pgtest.DSN(t)
	appDSN := pgtest.As(t, dsn, pgtest.App)
	db := openAs(t, appDSN)
	e := &opsEnv{dsn: dsn, appDSN: appDSN, db: db, su: openAs(t, dsn),
		uow:   postgres.NewUnitOfWork(db, 5*time.Second, noop.NewTracerProvider()),
		audit: postgres.NewAudit(db), outbox: postgres.NewOutbox(db, system.UUIDv7{}),
		rings: newRings(t), oldIndex: newIndex(t), newIndex: newIndex(t)}
	e.replica = e.withKeys(e.rings.before, e.oldIndex)
	return e
}

// withKeys is a replica on the environment's database with other keys.
func (e *opsEnv) withKeys(fc *crypto.FieldCrypto, bidx *crypto.BlindIndex) replica {
	return replica{fc: fc, bidx: bidx, accounts: postgres.NewAccounts(e.db, fc, bidx), sessions: postgres.NewSessions(e.db, fc),
		flows: postgres.NewFlows(e.db, fc, bidx, fakes.NewMetrics()), keys: postgres.NewIdempotencyKeys(e.db, fc), dir: postgres.NewDirectory(e.db, fc, bidx)}
}

func (e *opsEnv) do(t *testing.T, fn func(ctx context.Context) error) {
	t.Helper()
	if err := e.uow.Do(t.Context(), fn); err != nil {
		t.Fatal(err)
	}
}

// exec runs a statement as superuser.
func (e *opsEnv) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := e.su.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// count reads one number as superuser.
func (e *opsEnv) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := e.su.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// account creates an active account with a verified email, a password and a role.
func (e *opsEnv) account(t *testing.T, email string) uuid.UUID {
	t.Helper()
	id, identifier := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	e.do(t, func(ctx context.Context) error {
		return e.accounts.Create(ctx, account.NewAccount{ID: id, DisplayName: "Ada Lovelace", Locale: "en", RegisteredVia: "web",
			Identifiers: []account.NewIdentifier{{ID: identifier, Type: "email", Value: email, Verified: true}},
			Password:    &account.PasswordCredential{Hash: "$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$aGFzaA", PepperKID: "3"},
			Roles:       []string{"user"}, GrantedBy: "system"})
	})
	e.exec(t, "UPDATE accounts SET status = 'active' WHERE id = ?", id)
	return id
}

// someone is account with an email of its own.
func (e *opsEnv) someone(t *testing.T) uuid.UUID {
	t.Helper()
	e.n++
	return e.account(t, fmt.Sprintf("person%d@example.org", e.n))
}

// session creates a live session of the account and returns its id and refresh token's hash.
func (e *opsEnv) session(t *testing.T, accountID uuid.UUID) (uuid.UUID, []byte) {
	t.Helper()
	id, device := uuid.Must(uuid.NewV7()), uuid.New()
	hash := crypto.SHA256(id[:])
	e.do(t, func(ctx context.Context) error {
		if _, err := e.accounts.GetForUpdate(ctx, accountID); err != nil {
			return err
		}
		return e.sessions.Create(ctx, session.NewSession{ID: id, AccountID: accountID, ClientID: "web", AMR: []string{"pwd"},
			AuthTime: time.Now(), DeviceID: &device, UserAgent: "Mozilla/5.0", IdleTTL: time.Hour, AbsoluteTTL: 24 * time.Hour}, hash)
	})
	return id, hash
}

// version reads the account's version.
func (e *opsEnv) version(t *testing.T, id uuid.UUID) int {
	t.Helper()
	return e.count(t, "SELECT version FROM accounts WHERE id = ?", id)
}

// audited is an operator's audit row.
type audited struct {
	Account uuid.UUID
	Action  string
	Outcome string
	Details map[string]any
}

// audits returns the audit rows of the operator alice, oldest first.
func (e *opsEnv) audits(t *testing.T) []audited {
	t.Helper()
	rows, err := e.su.QueryContext(t.Context(), `SELECT coalesce(account_id, '00000000-0000-0000-0000-000000000000'), action, outcome, details::text
		FROM auth_audit WHERE actor_kind = 'operator' AND actor_id = 'alice' ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []audited
	for rows.Next() {
		var a audited
		var details string
		if err := rows.Scan(&a.Account, &a.Action, &a.Outcome, &details); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(details), &a.Details); err != nil {
			t.Fatal(err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// lastAudit checks the newest operator row's action and outcome, and returns it.
func (e *opsEnv) lastAudit(t *testing.T, action string, outcome app.Outcome) audited {
	t.Helper()
	all := e.audits(t)
	if len(all) == 0 {
		t.Fatalf("no operator audit row, want %s %s", action, outcome)
	}
	last := all[len(all)-1]
	if last.Action != action || last.Outcome != string(outcome) {
		t.Fatalf("the last audit row is %+v, want %s %s", last, action, outcome)
	}
	return last
}

// strings reads one text column as superuser, sorted.
func (e *opsEnv) strings(t *testing.T, query string, args ...any) []string {
	t.Helper()
	var out []string
	if err := e.su.NewRaw(query, args...).Scan(t.Context(), &out); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	slices.Sort(out)
	return out
}

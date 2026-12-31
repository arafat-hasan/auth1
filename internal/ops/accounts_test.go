package ops_test

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/ops"
)

func newAccounts(t *testing.T, e *opsEnv, audit app.AuditWriter) *ops.Accounts {
	t.Helper()
	a, err := ops.NewAccounts(postgres.NewOperatorAccounts(e.db, e.fc, e.oldIndex), e.uow, audit)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// closeAccount deletes the account as DELETE /v1/accounts/{id} does, with its event.
func (e *opsEnv) closeAccount(t *testing.T, id uuid.UUID) {
	t.Helper()
	e.do(t, func(ctx context.Context) error {
		a, err := e.accounts.GetForUpdate(ctx, id)
		if err != nil {
			return err
		}
		d, err := account.Transition(a.Status, account.Change{To: account.StatusDeleted}, nil, time.Now())
		if err != nil {
			return err
		}
		if err := e.accounts.ApplyStatus(ctx, id, d); err != nil {
			return err
		}
		for _, kind := range flow.Kinds() {
			if _, err := e.flows.CancelOpen(ctx, id, kind, flow.CloseAccountClosed); err != nil {
				return err
			}
		}
		return e.outbox.Event(ctx, app.EventDeleted, id, map[string]any{"account_id": id})
	})
}

// dump returns every row of every table as text, by table.
func (e *opsEnv) dump(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, table := range e.strings(t, `SELECT c.relname FROM pg_class c
		WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition`) {
		out[table] = e.strings(t, "SELECT t::text FROM "+table+" t")
	}
	return out
}

// personal gives the account personal data in every place that may hold it, and returns the texts
// that must be gone once it is erased.
func (e *opsEnv) personal(t *testing.T) (uuid.UUID, []string) {
	t.Helper()
	id, email := e.fillIndexes(t)
	sid, _ := e.session(t, id)
	device := e.strings(t, "SELECT device_id::text FROM sessions WHERE id = ?", sid)[0]
	e.exec(t, "INSERT INTO sign_in_throttles (account_id, bucket, updated_at) VALUES (?, ?, now())", id, "device:"+device)
	e.exec(t, `INSERT INTO auth_audit (at, account_id, actor_kind, actor_id, action, outcome, details, ip, user_agent)
		VALUES (now(), ?, 'account', ?, 'sign_in', 'success', '{}', '203.0.113.77', 'Mozilla/5.0')`, id, id)
	e.do(t, func(ctx context.Context) error {
		return e.outbox.Delivery(ctx, id, app.DeliveryRequest{Type: "auth.notice_new_sign_in", Channel: "email", Locale: "en",
			Recipient: "identifier:x", Variables: map[string]any{"user_agent": "Mozilla/5.0"}})
	})
	e.do(t, func(ctx context.Context) error {
		return e.outbox.Delivery(ctx, id, app.DeliveryRequest{Type: "auth.notice_new_sign_in", Channel: "email", Locale: "en",
			Recipient: "identifier:x", Variables: map[string]any{"user_agent": "Mozilla/5.0"}})
	})
	e.exec(t, "UPDATE outbox SET published_at = now() WHERE id = (SELECT id FROM outbox WHERE subject = ? AND destination = 'delivery' ORDER BY id LIMIT 1)", id)
	var gone []string
	for _, v := range []struct{ kind, value string }{{"email", email}, {"email", "new-" + email}} {
		b, err := e.oldIndex.Compute(v.kind, []byte(v.value))
		if err != nil {
			t.Fatal(err)
		}
		gone = append(gone, hex.EncodeToString(b))
	}
	return id, append(gone, "203.0.113.77", "Mozilla", device)
}

func TestErase(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	id, gone := e.personal(t)
	email := e.plaintexts(t, e.fc)["identifiers.value "+e.strings(t, "SELECT id::text FROM identifiers WHERE account_id = ?", id)[0]]
	e.closeAccount(t, id)
	before := e.dump(t)
	for _, s := range gone {
		if !contains(before, s) {
			t.Errorf("the test stores no %q", s)
		}
	}
	version := e.version(t, id)

	a := newAccounts(t, e, e.audit)
	got, err := a.Erase(t.Context(), "alice", id)
	want := app.ErasedAccount{Identifiers: 1, Flows: 3, Challenges: 3, Sessions: 1, Throttles: 1, Messages: 2, AuditRows: 1, Unsent: 1}
	if err != nil || got != want {
		t.Fatalf("Erase = %+v, %v; want %+v", got, err, want)
	}
	after := e.dump(t)
	for _, s := range gone {
		if contains(after, s) {
			t.Errorf("%q is still stored", s)
		}
	}
	identifier := e.strings(t, "SELECT id::text FROM identifiers WHERE account_id = ?", id)[0]
	if diff := cmp.Diff(map[string]string{"accounts.display_name " + id.String(): "", "identifiers.value " + identifier: "erased:" + identifier},
		e.plaintexts(t, e.fc)); diff != "" {
		t.Errorf("encrypted values (-want +got):\n%s", diff)
	}
	// What remains: the account, its roles, its audit rows and its events.
	if n := e.count(t, "SELECT count(*) FROM accounts WHERE id = ? AND status = 'deleted'", id); n != 1 {
		t.Error("the account row is gone")
	}
	for _, table := range []string{"account_roles", "auth_audit"} {
		if len(after[table]) < len(before[table]) {
			t.Errorf("rows of %s were deleted", table)
		}
	}
	if n := e.count(t, "SELECT count(*) FROM outbox WHERE subject = ? AND destination = 'event'", id); n != 1 {
		t.Errorf("%d events, want account.deleted alone", n)
	}
	if v := e.version(t, id); v != version+1 {
		t.Errorf("version %d, was %d", v, version)
	}
	last := e.lastAudit(t, "accounts.erase", app.OutcomeSuccess)
	if last.Account != id || last.Details["identifiers"] != 1.0 || last.Details["unsent"] != 1.0 {
		t.Errorf("audit = %+v", last)
	}

	// Again: nothing is left to erase.
	if got, err := a.Erase(t.Context(), "alice", id); err != nil || got != (app.ErasedAccount{}) {
		t.Errorf("again: Erase = %+v, %v; want nothing", got, err)
	}
	if got, err := newReencrypt(t, e, e.rings.during).Reencrypt(t.Context(), "alice", 2); err != nil || got.Resealed != 2 {
		t.Errorf("Reencrypt after the erasure = %+v, %v; want the two placeholders", got, err)
	}
	e.replica = e.withKeys(e.rings.during, e.oldIndex)
	// The address can register again, and a rebuild under the same key finds every index right.
	e.account(t, email)
	if got, err := newRebuild(t, e, e.oldIndex, nil).Rebuild(t.Context(), "alice"); err != nil || got != (app.RebuiltIndexes{}) {
		t.Errorf("Rebuild after the erasure = %+v, %v; want nothing", got, err)
	}
}

func contains(dump map[string][]string, s string) bool {
	for _, rows := range dump {
		if slices.ContainsFunc(rows, func(r string) bool { return strings.Contains(r, s) }) {
			return true
		}
	}
	return false
}

func TestEraseLeavesOthers(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	id, _ := e.personal(t)
	e.closeAccount(t, id)
	of := func() map[string][]string {
		out := e.dump(t)
		for table, rows := range out {
			out[table] = slices.DeleteFunc(rows, func(r string) bool { return strings.Contains(r, id.String()) })
		}
		// The erasure adds its own row, which names the erased account.
		for _, table := range []string{"challenge_sends", "challenges", "refresh_tokens"} {
			delete(out, table) // its rows name no account: counted below
		}
		return out
	}
	alone := of()
	other, _ := e.personal(t)
	before := of()
	if cmp.Equal(alone, before) {
		t.Fatal("the second account stored nothing")
	}
	if !slices.ContainsFunc(before["auth_audit"], func(r string) bool {
		return strings.Contains(r, other.String()) && strings.Contains(r, "203.0.113.77") && strings.Contains(r, "Mozilla")
	}) {
		t.Fatal("the second account has no audit row with an address and a user agent")
	}
	challenges := e.count(t, "SELECT count(*) FROM challenges c JOIN flows f ON f.id = c.flow_id WHERE f.account_id <> ?", id)
	if _, err := newAccounts(t, e, e.audit).Erase(t.Context(), "alice", id); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(before, of()); diff != "" {
		t.Errorf("another account's rows changed (-before +after):\n%s", diff)
	}
	if n := e.count(t, "SELECT count(*) FROM challenge_sends"); n != challenges {
		t.Errorf("%d sends, want the other account's %d", n, challenges)
	}
	if n := e.count(t, "SELECT count(*) FROM refresh_tokens"); n != 1 {
		t.Errorf("%d refresh tokens, want the other account's", n)
	}
}

func TestEraseRefuses(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	id, _ := e.personal(t)
	a := newAccounts(t, e, e.audit)
	for _, status := range []string{"active", "pending"} {
		e.exec(t, "UPDATE accounts SET status = ? WHERE id = ?", status, id)
		before := e.dump(t)
		if _, err := a.Erase(t.Context(), "alice", id); !errors.Is(err, app.ErrAccountNotDeleted) {
			t.Errorf("%s: Erase = %v, want ErrAccountNotDeleted", status, err)
		}
		after := e.dump(t)
		delete(before, "auth_audit")
		delete(after, "auth_audit")
		if diff := cmp.Diff(before, after); diff != "" {
			t.Errorf("%s: a refused erasure changed rows:\n%s", status, diff)
		}
		if last := e.lastAudit(t, "accounts.erase", app.OutcomeFailure); last.Account != id || last.Details["reason"] != "account not deleted" {
			t.Errorf("audit = %+v", last)
		}
	}
	if _, err := a.Erase(t.Context(), "alice", uuid.New()); !errors.Is(err, app.ErrAccountUnknown) {
		t.Errorf("unknown: Erase = %v, want ErrAccountUnknown", err)
	}
	if last := e.lastAudit(t, "accounts.erase", app.OutcomeFailure); last.Details["reason"] != "no such account" {
		t.Errorf("audit = %+v", last)
	}
}

func TestEraseInterrupted(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	id, _ := e.personal(t)
	e.closeAccount(t, id)
	before := e.dump(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// Cancelled after its last write, before the commit.
	if _, err := newAccounts(t, e, &cancelAudit{AuditWriter: e.audit, n: 1, cancel: cancel}).Erase(ctx, "alice", id); !errors.Is(err, context.Canceled) {
		t.Fatalf("Erase = %v, want context.Canceled", err)
	}
	after := e.dump(t)
	delete(before, "auth_audit")
	delete(after, "auth_audit")
	if diff := cmp.Diff(before, after); diff != "" {
		t.Errorf("an interrupted erasure changed rows:\n%s", diff)
	}
	if last := e.lastAudit(t, "accounts.erase", app.OutcomeFailure); last.Details["reason"] != "interrupted" {
		t.Errorf("audit = %+v", last)
	}
	if got, err := newAccounts(t, e, e.audit).Erase(t.Context(), "alice", id); err != nil || got.Sessions != 1 {
		t.Errorf("second run: Erase = %+v, %v", got, err)
	}
}

// TestEraseClaimedMessage erases while a relay is sending a message of the account.
func TestEraseClaimedMessage(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	id, _ := e.personal(t)
	e.closeAccount(t, id)
	relay := postgres.NewDeliveryOutbox(e.db, e.uow)
	claim, err := relay.Claim(t.Context(), 10, time.Minute)
	if err != nil || len(claim.Rows) != 1 {
		t.Fatalf("Claim = %+v, %v; want the unsent message", claim, err)
	}
	if got, err := newAccounts(t, e, e.audit).Erase(t.Context(), "alice", id); err != nil || got.Messages != 2 {
		t.Fatalf("Erase = %+v, %v", got, err)
	}
	if err := relay.Publish(t.Context(), claim.Rows[0], ""); !errors.Is(err, app.ErrClaimLost) {
		t.Errorf("Publish after the erasure = %v, want ErrClaimLost", err)
	}
}

// pendingAccount creates an account that nobody completed, with a password and an open flow in state,
// a registration's or an invitation's.
func (e *opsEnv) pendingAccount(t *testing.T, state flow.State) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	e.do(t, func(ctx context.Context) error {
		if err := e.accounts.Create(ctx, account.NewAccount{ID: id, DisplayName: "Ada", Locale: "en", RegisteredVia: "web",
			Identifiers: []account.NewIdentifier{{ID: uuid.Must(uuid.NewV7()), Type: "email", Value: "ada@example.org"}},
			Password:    &account.PasswordCredential{Hash: "$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$aGFzaA", PepperKID: "3"},
			GrantedBy:   "system"}); err != nil {
			return err
		}
		if _, err := e.accounts.GetForUpdate(ctx, id); err != nil {
			return err
		}
		return e.flows.Open(ctx, flow.NewFlow{ID: uuid.Must(uuid.NewV7()), Kind: state.Kind(), AccountID: id, ClientID: "web",
			HandleHash: crypto.SHA256(id[:]), State: state, ExpiresAt: time.Now().Add(time.Hour)})
	})
	return id
}

// TestEraseExpiredAccount erases an account whose registration expired, which keeps its credentials
// until the purge (account.Expire).
func TestEraseExpiredAccount(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	id := e.pendingAccount(t, flow.RegistrationState{PendingTypes: []string{"email"}})
	e.do(t, func(ctx context.Context) error {
		a, err := e.accounts.GetForUpdate(ctx, id)
		if err != nil {
			return err
		}
		d, ok := account.Expire(a.Status)
		if !ok {
			t.Errorf("a %s account does not expire", a.Status)
		}
		if _, err := e.flows.CancelOpen(ctx, id, flow.KindRegistration, flow.CloseExpired); err != nil {
			return err
		}
		return e.accounts.ApplyStatus(ctx, id, d)
	})
	// Nothing gives a pending account these today; an erasure does not rely on that.
	e.exec(t, "INSERT INTO totp_factors (account_id, secret, created_at) VALUES (?, '\\x0100', now())", id)
	e.exec(t, "INSERT INTO recovery_codes (id, account_id, code_mac, batch, created_at) VALUES (?, ?, '\\x01', ?, now())", uuid.New(), id, uuid.New())
	credentials := func() int {
		return e.count(t, `SELECT (SELECT count(*) FROM password_credentials) + (SELECT count(*) FROM totp_factors) + (SELECT count(*) FROM recovery_codes)`)
	}
	if n := credentials(); n != 3 {
		t.Fatalf("%d credentials before the erasure, want 3", n)
	}
	if got, err := newAccounts(t, e, e.audit).Erase(t.Context(), "alice", id); err != nil || got.Credentials != 3 {
		t.Fatalf("Erase = %+v, %v; want 3 credentials deleted", got, err)
	}
	if n := credentials(); n != 0 {
		t.Errorf("%d credentials are still stored", n)
	}
}

// TestEraseKeepsPurge erases an account closed while pending, which the purge must still find.
func TestEraseKeepsPurge(t *testing.T) {
	t.Parallel()
	for _, state := range []flow.State{flow.RegistrationState{PendingTypes: []string{"email"}},
		flow.InvitationState{Roles: []string{"user"}, PendingTypes: []string{"email"}}} {
		t.Run(string(state.Kind()), func(t *testing.T) {
			t.Parallel()
			testEraseKeepsPurge(t, state)
		})
	}
}

func testEraseKeepsPurge(t *testing.T, state flow.State) {
	t.Helper()
	e := newOpsEnv(t)
	id := e.pendingAccount(t, state)
	e.closeAccount(t, id)
	if got, err := newAccounts(t, e, e.audit).Erase(t.Context(), "alice", id); err != nil || got.Identifiers != 1 || got.Flows != 0 {
		t.Fatalf("Erase = %+v, %v; want its flow kept", got, err)
	}
	time.Sleep(5 * time.Millisecond)
	e.do(t, func(ctx context.Context) error {
		n, err := postgres.NewRetention(e.db).PurgeExpiredAccounts(ctx, time.Millisecond, 10)
		if err == nil && n != 1 {
			t.Errorf("the purge deleted %d accounts, want 1", n)
		}
		return err
	})
}

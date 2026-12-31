package ops_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/session"
	"github.com/arafat-hasan/auth1/internal/ops"
)

// notEncrypted are the bytea columns that hold no ciphertext: hashes, MACs and blind indexes.
var notEncrypted = []string{
	"identifiers.value_bidx", "recovery_codes.code_mac", "flows.handle_hash", "challenges.target_bidx", "challenges.secret_mac",
	"refresh_tokens.token_hash", "refresh_tokens.successor_hash", "idempotency_keys.request_hash", "challenge_sends.target_bidx",
	"schema_migrations.checksum",
}

// TestEveryEncryptedColumnCovered fails when a migration adds a bytea column that re-encryption
// does not cover: give it a place in the store's list, or name it in notEncrypted.
func TestEveryEncryptedColumnCovered(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	got := e.strings(t, `SELECT c.relname || '.' || a.attname FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition
			AND a.attnum > 0 AND NOT a.attisdropped AND a.atttypid = 'bytea'::regtype`)
	want := append(postgres.NewOperatorFields(e.db, e.fc).Columns(), notEncrypted...)
	slices.Sort(want)
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("bytea columns (-known +schema):\n%s", diff)
	}
}

// ciphertexts reads every encrypted value as "<table>.<column> <row>".
func (e *opsEnv) ciphertexts(t *testing.T) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, column := range postgres.NewOperatorFields(e.db, e.fc).Columns() {
		table, col, _ := strings.Cut(column, ".")
		row := "id::text"
		switch table {
		case "totp_factors":
			row = "account_id::text"
		case "refresh_tokens":
			row = "encode(token_hash, 'hex')"
		case "idempotency_keys":
			row = "encode(sha256(convert_to(caller, 'UTF8') || '\\x00'::bytea || convert_to(key, 'UTF8')), 'hex')"
		}
		rows, err := e.su.QueryContext(t.Context(), "SELECT "+row+", "+col+" FROM "+table+" WHERE "+col+" IS NOT NULL")
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var id string
			var b []byte
			if err := rows.Scan(&id, &b); err != nil {
				t.Fatal(err)
			}
			out[column+" "+id] = b
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// plaintexts opens every encrypted value under fc's keys.
func (e *opsEnv) plaintexts(t *testing.T, fc app.FieldCrypto) map[string]string {
	t.Helper()
	out := map[string]string{}
	for at, b := range e.ciphertexts(t) {
		column, row, _ := strings.Cut(at, " ")
		table, col, _ := strings.Cut(column, ".")
		p, err := fc.Open(app.Place{Table: table, Column: col, Row: row}, b)
		if err != nil {
			t.Errorf("%s does not open: %v", at, err)
			continue
		}
		out[at] = string(p)
	}
	return out
}

// underKey counts the values under the field key id.
func (e *opsEnv) underKey(t *testing.T, id byte) int {
	t.Helper()
	n := 0
	for _, b := range e.ciphertexts(t) {
		if bytes.HasPrefix(b, []byte{1, 0, id}) {
			n++
		}
	}
	return n
}

// fill gives a new account a value in every encrypted column, and returns the account, its rotated
// session and that session's first token.
func (e *opsEnv) fill(t *testing.T) (id, sid uuid.UUID, token []byte) {
	t.Helper()
	id = e.someone(t)
	sid, token = e.session(t, id)
	e.do(t, func(ctx context.Context) error {
		_, err := e.accounts.GetForUpdate(ctx, id)
		if err != nil {
			return err
		}
		if _, err := e.accounts.StartTOTP(ctx, id, []byte("totp secret "+id.String())); err != nil {
			return err
		}
		f := flow.NewFlow{ID: uuid.Must(uuid.NewV7()), Kind: flow.KindTOTPReplacement, AccountID: id, ClientID: "web",
			HandleHash: crypto.SHA256(id[:]), State: flow.TOTPReplacementState{}, PendingSecret: flow.Secret("pending " + id.String()),
			ExpiresAt: time.Now().Add(time.Hour)}
		if err := e.flows.Open(ctx, f); err != nil {
			return err
		}
		if err := e.flows.OpenChallenge(ctx, flow.NewChallengeRecord{ID: uuid.Must(uuid.NewV7()), FlowID: f.ID, Purpose: flow.PurposePhoneChange,
			Method: flow.MethodSMSOTP, TargetType: "phone", TargetValue: fmt.Sprintf("+4477009%05d", e.n), SecretMAC: crypto.SHA256(id[:]),
			Secret: flow.Secret("123456"), MaxAttempts: 5, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			return err
		}
		return nil
	})
	e.do(t, func(ctx context.Context) error {
		if _, _, err := e.sessions.FindToken(ctx, token, time.Minute); err != nil {
			return err
		}
		_, err := e.sessions.Rotate(ctx, sid, token, crypto.SHA256(token), session.Secret("successor "+sid.String()), time.Hour)
		return err
	})
	req := app.IdempotencyRequest{Caller: "mesh:orders", Key: "key-" + id.String(), Hash: crypto.SHA256(id[:])}
	e.do(t, func(ctx context.Context) error {
		if _, err := e.keys.Claim(ctx, req, time.Hour); err != nil {
			return err
		}
		return e.keys.Store(ctx, req, app.IdempotentResponse{Status: 200, ContentType: "application/json", Body: []byte(`{"n":"Ada"}`)})
	})
	return id, sid, token
}

func newReencrypt(t *testing.T, e *opsEnv, fc app.FieldResealer) *ops.Fields {
	t.Helper()
	return newReencryptWait(t, e, fc, 5*time.Millisecond)
}

// newReencryptWait is newReencrypt with another wait between the passes.
func newReencryptWait(t *testing.T, e *opsEnv, fc app.FieldResealer, wait time.Duration) *ops.Fields {
	t.Helper()
	f, err := ops.NewFields(postgres.NewOperatorFields(e.db, fc), e.audit, wait)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestReencrypt(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	var token []byte
	for range 3 {
		_, _, token = e.fill(t)
	}
	before := e.plaintexts(t, e.rings.before)
	columns := postgres.NewOperatorFields(e.db, e.fc).Columns()
	for _, c := range columns {
		if !slices.ContainsFunc(slices.Collect(keysOf(before)), func(at string) bool { return strings.HasPrefix(at, c+" ") }) {
			t.Errorf("the test puts no value in %s", c)
		}
	}
	versions := e.strings(t, "SELECT id || ' ' || version || ' ' || updated_at FROM accounts")

	got, err := newReencrypt(t, e, e.rings.during).Reencrypt(t.Context(), "alice", 2)
	if err != nil || got.Resealed != len(before) || got.Key != 2 {
		t.Fatalf("Reencrypt = %+v, %v; want %d values under key 2", got, err, len(before))
	}
	if n := e.underKey(t, 1); n != 0 {
		t.Errorf("%d values are under the old key", n)
	}
	// The old key is gone from the keyring now.
	if diff := cmp.Diff(before, e.plaintexts(t, e.rings.after)); diff != "" {
		t.Errorf("values changed (-before +after):\n%s", diff)
	}
	if diff := cmp.Diff(versions, e.strings(t, "SELECT id || ' ' || version || ' ' || updated_at FROM accounts")); diff != "" {
		t.Errorf("accounts moved (-before +after):\n%s", diff)
	}
	// And through a repository: the grace window's stored successor.
	after := e.withKeys(e.rings.after, e.oldIndex)
	e.do(t, func(ctx context.Context) error {
		tok, _, err := after.sessions.FindToken(ctx, token, time.Minute)
		if err != nil {
			return err
		}
		if s, ok, err := after.sessions.Successor(ctx, tok.SessionID, token, time.Minute); err != nil || !ok || !strings.HasPrefix(string(s), "successor ") {
			return fmt.Errorf("successor found %t: %w", ok, err)
		}
		return nil
	})
	a := e.lastAudit(t, "crypto.reencrypt", app.OutcomeSuccess)
	if a.Details["values"] != float64(len(before)) || a.Details["key_id"] != 2.0 {
		t.Errorf("audit = %+v", a)
	}

	sealed := e.ciphertexts(t)
	if got, err := newReencrypt(t, e, e.rings.during).Reencrypt(t.Context(), "alice", 2); err != nil || got.Resealed != 0 {
		t.Errorf("again: Reencrypt = %+v, %v; want nothing left", got, err)
	}
	if diff := cmp.Diff(sealed, e.ciphertexts(t)); diff != "" {
		t.Error("the second run rewrote values")
	}
}

// TestReencryptPages goes over every column in pages of 2, whose cursor is the key of the last row.
func TestReencryptPages(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	const rows = 5
	for range rows {
		e.fill(t)
	}
	before := e.plaintexts(t, e.rings.before)
	store := postgres.NewOperatorFields(e.db, e.rings.during)
	for _, column := range store.Columns() {
		var after []string
		resealed, pages := 0, 0
		for {
			page, err := store.Reseal(t.Context(), column, after, 2)
			if err != nil || page.Left != 0 || page.Unreadable != 0 {
				t.Fatalf("%s: Reseal past %v = %+v, %v", column, after, page, err)
			}
			resealed += page.Resealed
			if pages++; pages > rows {
				t.Fatalf("%s: the pages do not end", column)
			}
			if page.Next == nil {
				break
			}
			after = page.Next
		}
		if resealed != rows || pages != 3 {
			t.Errorf("%s: %d values in %d pages, want %d in 3", column, resealed, pages, rows)
		}
	}
	if n := e.underKey(t, 1); n != 0 {
		t.Errorf("%d values are under the old key", n)
	}
	if diff := cmp.Diff(before, e.plaintexts(t, e.rings.after)); diff != "" {
		t.Errorf("values changed (-before +after):\n%s", diff)
	}
}

// TestReencryptLargeValues rewrites a page of more than one statement holds (maxResealBytes).
func TestReencryptLargeValues(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	const rows = 20
	body := bytes.Repeat([]byte("x"), 60<<10)
	e.do(t, func(ctx context.Context) error {
		for i := range rows {
			req := app.IdempotencyRequest{Caller: "mesh:orders", Key: fmt.Sprintf("key-%d", i), Hash: crypto.SHA256(body)}
			if _, err := e.keys.Claim(ctx, req, time.Hour); err != nil {
				return err
			}
			if err := e.keys.Store(ctx, req, app.IdempotentResponse{Status: 200, ContentType: "text/plain", Body: body}); err != nil {
				return err
			}
		}
		return nil
	})
	page, err := postgres.NewOperatorFields(e.db, e.rings.during).Reseal(t.Context(), "idempotency_keys.response", nil, 200)
	if err != nil || page.Resealed != rows || page.Left != 0 {
		t.Errorf("Reseal = %+v, %v; want %d values", page, err, rows)
	}
	if n := e.underKey(t, 1); n != 0 {
		t.Errorf("%d values are under the old key", n)
	}
}

// TestResealRefuses checks what would make a page look like the last one, or every value look done.
func TestResealRefuses(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	e.someone(t)
	if _, err := postgres.NewOperatorFields(e.db, e.rings.during).Reseal(t.Context(), "accounts.display_name", nil, 0); err == nil {
		t.Error("a page of no rows was accepted")
	}
	if _, err := postgres.NewOperatorFields(e.db, noHeader{e.rings.during}).Reseal(t.Context(), "accounts.display_name", nil, 10); err == nil {
		t.Error("a key without a header was accepted")
	}
}

type noHeader struct{ app.FieldResealer }

func (noHeader) ActiveKey() (uint16, []byte) { return 2, nil }

// TestReencryptManyRows runs the command over more rows than one page of it holds.
func TestReencryptManyRows(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	const rows = 2*ops.ResealBatch + 1
	for range rows {
		e.someone(t)
	}
	got, err := newReencrypt(t, e, e.rings.during).Reencrypt(t.Context(), "alice", 2)
	if err != nil || got.Columns["accounts.display_name"] != rows || got.Columns["identifiers.value"] != rows {
		t.Errorf("Reencrypt = %+v, %v; want %d names and identifiers", got, err, rows)
	}
	if n := e.underKey(t, 1); n != 0 {
		t.Errorf("%d values are under the old key", n)
	}
}

// TestReencryptKeyNotActive runs with a keyring that has not got the new key active yet: it must not
// move a value back to the old key, nor report that nothing is left to move.
func TestReencryptKeyNotActive(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	e.fill(t)
	if _, err := newReencrypt(t, e, e.rings.during).Reencrypt(t.Context(), "alice", 2); err != nil {
		t.Fatal(err)
	}
	before := e.ciphertexts(t)
	got, err := newReencrypt(t, e, e.rings.prepared).Reencrypt(t.Context(), "alice", 2)
	if !errors.Is(err, ops.ErrKeyNotActive) || got.Resealed != 0 {
		t.Errorf("Reencrypt = %+v, %v; want ErrKeyNotActive", got, err)
	}
	if diff := cmp.Diff(before, e.ciphertexts(t)); diff != "" {
		t.Error("a refused run rewrote values")
	}
	a := e.lastAudit(t, "crypto.reencrypt", app.OutcomeFailure)
	if a.Details["reason"] != "key not active" || a.Details["key_id"] != 2.0 || a.Details["active_key_id"] != 1.0 {
		t.Errorf("audit = %+v", a)
	}
}

// keysOf yields m's keys.
func keysOf[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// hookCrypto calls opened after each Open.
type hookCrypto struct {
	app.FieldResealer
	mu     sync.Mutex
	n      int
	opened func(n int)
}

func (h *hookCrypto) Open(p app.Place, b []byte) ([]byte, error) {
	v, err := h.FieldResealer.Open(p, b)
	h.mu.Lock()
	h.n++
	n := h.n
	h.mu.Unlock()
	h.opened(n)
	return v, err
}

func TestReencryptInterrupted(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	for range 3 {
		e.fill(t)
	}
	before := e.plaintexts(t, e.rings.before)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	got, err := newReencrypt(t, e, &hookCrypto{FieldResealer: e.rings.during, opened: func(n int) {
		if n == 8 {
			cancel()
		}
	}}).Reencrypt(ctx, "alice", 2)
	if !errors.Is(err, context.Canceled) || got.Resealed == 0 || got.Resealed == len(before) {
		t.Fatalf("Reencrypt = %+v, %v; want it cancelled part of the way", got, err)
	}
	if a := e.lastAudit(t, "crypto.reencrypt", app.OutcomeFailure); a.Details["reason"] != "interrupted" || a.Details["values"] != float64(got.Resealed) {
		t.Errorf("audit = %+v", a)
	}
	if diff := cmp.Diff(before, e.plaintexts(t, e.rings.during)); diff != "" {
		t.Errorf("values changed (-before +after):\n%s", diff)
	}
	second, err := newReencrypt(t, e, e.rings.during).Reencrypt(t.Context(), "alice", 2)
	if err != nil || second.Resealed != len(before)-got.Resealed || e.underKey(t, 1) != 0 {
		t.Errorf("second run = %+v, %v; want the other %d", second, err, len(before)-got.Resealed)
	}
}

// TestReencryptKeepsConcurrentChange changes a value between its read and its rewrite.
func TestReencryptKeepsConcurrentChange(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	id := e.someone(t)
	name := "Grace Hopper"
	live := e.withKeys(e.rings.during, e.oldIndex)
	fc := &hookCrypto{FieldResealer: e.rings.during, opened: func(n int) {
		if n == 1 { // the first column is accounts.display_name
			if err := e.rename(t.Context(), live, id, name); err != nil {
				t.Error(err)
			}
		}
	}}
	page, err := postgres.NewOperatorFields(e.db, fc).Reseal(t.Context(), "accounts.display_name", nil, 10)
	if err != nil || page.Resealed != 0 || page.Left != 1 {
		t.Errorf("Reseal = %+v, %v; want the row left", page, err)
	}
	if got := e.plaintexts(t, e.rings.during)["accounts.display_name "+id.String()]; got != name {
		t.Errorf("display name = %q, want the concurrent %q", got, name)
	}
}

// rename changes the account's display name as the replica r does.
func (e *opsEnv) rename(ctx context.Context, r replica, id uuid.UUID, name string) error {
	return e.uow.Do(ctx, func(ctx context.Context) error {
		if _, err := r.accounts.GetForUpdate(ctx, id); err != nil {
			return err
		}
		return r.accounts.SetProfile(ctx, id, account.ProfileChange{DisplayName: &name})
	})
}

func TestReencryptLockedRow(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	id := e.someone(t)
	e.someone(t)
	tx, err := e.su.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(t.Context(), "SELECT 1 FROM accounts WHERE id = ? FOR UPDATE", id); err != nil {
		t.Fatal(err)
	}
	r := newReencrypt(t, e, e.rings.during)
	if got, err := r.Reencrypt(t.Context(), "alice", 2); !errors.Is(err, ops.ErrStillSealing) || got.Resealed != 3 {
		t.Fatalf("Reencrypt = %+v, %v; want all but the locked row and ErrStillSealing", got, err)
	}
	if a := e.lastAudit(t, "crypto.reencrypt", app.OutcomeFailure); a.Details["reason"] != "values left under another key" {
		t.Errorf("audit = %+v", a)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got, err := r.Reencrypt(t.Context(), "alice", 2); err != nil || got.Resealed != 1 {
		t.Errorf("once unlocked: Reencrypt = %+v, %v; want the one row", got, err)
	}
}

func TestReencryptUnreadable(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	bad, good := e.someone(t), e.someone(t)
	// Moved from another row, so it does not open here (T-35).
	e.exec(t, "UPDATE accounts SET display_name = (SELECT display_name FROM accounts WHERE id = ?) WHERE id = ?", good, bad)
	e.exec(t, "INSERT INTO idempotency_keys (caller, key, request_hash, response, created_at) VALUES ('mesh:secret-caller', 'secret-key', '', '\\x0100', now())")
	got, err := newReencrypt(t, e, e.rings.during).Reencrypt(t.Context(), "alice", 2)
	if !errors.Is(err, ops.ErrUnreadable) || got.Resealed != 3 {
		t.Fatalf("Reencrypt = %+v, %v; want the readable values and ErrUnreadable", got, err)
	}
	want := []string{"accounts.display_name " + bad.String()} // not the caller's key
	if diff := cmp.Diff(want, got.UnreadableRows); diff != "" {
		t.Errorf("unreadable (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(map[string]int{"accounts.display_name": 1, "idempotency_keys.response": 1}, got.Unreadable); diff != "" {
		t.Errorf("unreadable counts (-want +got):\n%s", diff)
	}
	if a := e.lastAudit(t, "crypto.reencrypt", app.OutcomeFailure); a.Details["reason"] != "values that cannot be opened" || a.Details["unreadable"] != 2.0 {
		t.Errorf("audit = %+v", a)
	}
}

// TestReencryptLive runs beside profile changes and refreshes, first of replicas that have the new
// key active, then with one that still seals under the old key.
func TestReencryptLive(t *testing.T) {
	t.Parallel()
	e := newOpsEnv(t)
	var ids []uuid.UUID
	for range 30 {
		ids = append(ids, e.someone(t))
	}
	beside := func(r replica, run func()) (names map[uuid.UUID]string, writes map[uuid.UUID]int) {
		names, writes = map[uuid.UUID]string{}, map[uuid.UUID]int{}
		ctx, stop := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		wg.Go(func() {
			for i := 0; ctx.Err() == nil; i++ {
				id, name := ids[i%len(ids)], fmt.Sprintf("Name %d", i)
				if err := e.rename(context.WithoutCancel(ctx), r, id, name); err != nil {
					t.Errorf("a profile change failed beside the run: %v", err)
					return
				}
				names[id] = name
				writes[id]++
			}
		})
		run()
		stop()
		wg.Wait()
		return names, writes
	}
	check := func(names map[uuid.UUID]string, writes map[uuid.UUID]int, versions map[uuid.UUID]int) {
		t.Helper()
		plain := e.plaintexts(t, e.rings.during)
		for id, name := range names {
			if got := plain["accounts.display_name "+id.String()]; got != name {
				t.Errorf("display name = %q, want the last written %q", got, name)
			}
		}
		for _, id := range ids {
			if got := e.version(t, id); got != versions[id]+writes[id] {
				t.Errorf("version %d, want %d: the run moved it", got, versions[id]+writes[id])
			}
		}
	}
	versions := func() map[uuid.UUID]int {
		out := map[uuid.UUID]int{}
		for _, id := range ids {
			out[id] = e.version(t, id)
		}
		return out
	}

	was := versions()
	names, writes := beside(e.withKeys(e.rings.during, e.oldIndex), func() {
		if _, err := newReencrypt(t, e, e.rings.during).Reencrypt(t.Context(), "alice", 2); err != nil {
			t.Errorf("Reencrypt beside reloaded replicas: %v", err)
		}
	})
	check(names, writes, was)
	if n := e.underKey(t, 1); n != 0 {
		t.Errorf("%d values are under the old key", n)
	}

	// The wait gives the stale replica time to write between any two passes, and the first pass finds
	// what it wrote before the run.
	old := e.withKeys(e.rings.prepared, e.oldIndex)
	name := "Written under the old key"
	if err := e.rename(t.Context(), old, ids[0], name); err != nil {
		t.Fatal(err)
	}
	was = versions()
	names, writes = beside(old, func() {
		if _, err := newReencryptWait(t, e, e.rings.during, 200*time.Millisecond).Reencrypt(t.Context(), "alice", 2); !errors.Is(err, ops.ErrStillSealing) {
			t.Errorf("Reencrypt beside a replica on the old key = %v, want ErrStillSealing", err)
		}
	})
	check(names, writes, was)
}

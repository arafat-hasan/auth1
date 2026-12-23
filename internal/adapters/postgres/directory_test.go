package postgres_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

var _ app.DirectoryStore = (*postgres.Directory)(nil)

// openCounter counts FieldCrypto.Open calls by place table and column.
type openCounter struct {
	app.FieldCrypto
	names, values atomic.Int64
}

func (c *openCounter) Open(p app.Place, ciphertext []byte) ([]byte, error) {
	if p.Table == "identifiers" {
		c.values.Add(1)
	} else {
		c.names.Add(1)
	}
	return c.FieldCrypto.Open(p, ciphertext)
}

type directoryEnv struct {
	*accountsEnv
	dir   *postgres.Directory
	opens *openCounter
}

func directoryDB(t *testing.T) *directoryEnv {
	t.Helper()
	counter := &openCounter{}
	e := accountsDBWith(t, func(fc app.FieldCrypto) app.FieldCrypto { counter.FieldCrypto = fc; return counter })
	return &directoryEnv{accountsEnv: e, dir: postgres.NewDirectory(e.app, counter, e.bidx), opens: counter}
}

// fixture creates an account with identifiers ids (type → value, verified when the value ends with
// "!" which is dropped), roles, and then status set in SQL. It returns the account's id.
func (e *directoryEnv) fixture(t *testing.T, status account.Status, roles []string, ids map[string]string) uuid.UUID {
	t.Helper()
	a := account.NewAccount{
		ID: e.ids.New(), DisplayName: "Name of " + string(status), Locale: "en-GB", RegisteredVia: "web",
		Password: &account.PasswordCredential{Hash: "$argon2id$v=19$m=65536,t=2,p=1$c2FsdA$aGFzaA", PepperKID: "3"},
		Roles:    roles,
	}
	for _, typ := range []string{"email", "phone"} {
		v, ok := ids[typ]
		if !ok {
			continue
		}
		verified := len(v) > 0 && v[len(v)-1] == '!'
		if verified {
			v = v[:len(v)-1]
		}
		a.Identifiers = append(a.Identifiers, account.NewIdentifier{ID: e.ids.New(), Type: typ, Value: v, Verified: verified})
	}
	e.create(t, a)
	switch status {
	case account.StatusPending:
	case account.StatusSuspended, account.StatusBanned:
		e.exec(t, "UPDATE accounts SET status = ?, status_reason = 'abuse' WHERE id = ?", string(status), a.ID)
	default:
		e.exec(t, "UPDATE accounts SET status = ? WHERE id = ?", string(status), a.ID)
	}
	return a.ID
}

func recordIDs(recs []app.DirectoryRecord) []uuid.UUID {
	out := []uuid.UUID{}
	for _, r := range recs {
		out = append(out, r.ID)
	}
	return out
}

func TestDirectoryRecords(t *testing.T) {
	t.Parallel()
	e := directoryDB(t)
	ctx := t.Context()
	id := e.fixture(t, account.StatusSuspended, []string{"zeta", "alpha"},
		map[string]string{"email": "ada@example.com!", "phone": "+447400123456"})
	until := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	e.exec(t, "UPDATE accounts SET status_until = ? WHERE id = ?", until, id)
	// A retired identifier is not current, so not in the record.
	old := e.ids.New()
	e.do(t, func(ctx context.Context) error {
		if err := e.repo.RetireIdentifiers(ctx, id); err != nil {
			return err
		}
		if err := e.repo.AddIdentifier(ctx, id, account.NewIdentifier{ID: old, Type: "email", Value: "old@example.com"}); err != nil {
			return err
		}
		if err := e.repo.RetireIdentifier(ctx, old); err != nil {
			return err
		}
		if err := e.repo.AddIdentifier(ctx, id, account.NewIdentifier{ID: e.ids.New(), Type: "email", Value: "ada@example.com", Verified: true}); err != nil {
			return err
		}
		return e.repo.AddIdentifier(ctx, id, account.NewIdentifier{ID: e.ids.New(), Type: "phone", Value: "+447400123456"})
	})
	plain := e.fixture(t, account.StatusActive, nil, map[string]string{"email": "bob@example.com!"})
	e.do(t, func(ctx context.Context) error {
		if ok, err := e.repo.StartTOTP(ctx, plain, []byte("12345678901234567890")); err != nil || !ok {
			return fmt.Errorf("start totp: %t %w", ok, err)
		}
		if ok, err := e.repo.ConfirmTOTP(ctx, plain, 7); err != nil || !ok {
			return fmt.Errorf("confirm totp: %t %w", ok, err)
		}
		return nil
	})
	unconfirmed := e.fixture(t, account.StatusActive, nil, nil)
	e.do(t, func(ctx context.Context) error {
		_, err := e.repo.StartTOTP(ctx, unconfirmed, []byte("12345678901234567890"))
		return err
	})

	recs, err := e.dir.Records(ctx, []uuid.UUID{id, plain, unconfirmed, e.ids.New()}, app.DirectoryQuery{Values: true})
	if err != nil {
		t.Fatal(err)
	}
	byID := map[uuid.UUID]app.DirectoryRecord{}
	for _, r := range recs {
		byID[r.ID] = r
	}
	if len(recs) != 3 {
		t.Fatalf("got %d records, want 3", len(recs))
	}
	got := byID[id]
	if got.Version < 1 || got.CreatedAt.IsZero() {
		t.Errorf("version %d, created %v", got.Version, got.CreatedAt)
	}
	want := app.DirectoryRecord{
		ID: id, DisplayName: "Name of suspended", Status: account.StatusSuspended, StatusReason: "abuse",
		StatusUntil: &until, Roles: []string{"alpha", "zeta"}, Locale: "en-GB",
		Identifiers: []app.DirectoryIdentifier{{Type: "email", Value: "ada@example.com"}, {Type: "phone", Value: "+447400123456"}},
	}
	opts := cmp.Options{
		cmpopts.IgnoreFields(app.DirectoryRecord{}, "CreatedAt", "Version"),
		cmpopts.IgnoreFields(app.DirectoryIdentifier{}, "VerifiedAt"),
		cmp.Comparer(func(a, b app.DirectoryIdentifier) bool {
			return a.Type == b.Type && a.Value == b.Value && (a.VerifiedAt == nil) == (b.VerifiedAt == nil)
		}),
	}
	want.Identifiers[0].VerifiedAt = &until // any non-nil: verified
	if diff := cmp.Diff(want, got, opts); diff != "" {
		t.Errorf("record (-want +got):\n%s", diff)
	}
	if !byID[plain].MFAEnrolled || byID[unconfirmed].MFAEnrolled || got.MFAEnrolled {
		t.Errorf("mfa_enrolled: confirmed %t, unconfirmed %t, none %t", byID[plain].MFAEnrolled, byID[unconfirmed].MFAEnrolled, got.MFAEnrolled)
	}
	if byID[plain].Roles == nil || len(byID[plain].Roles) != 0 {
		t.Errorf("roles of an account without roles = %#v, want []", byID[plain].Roles)
	}
	if byID[unconfirmed].Identifiers == nil || len(byID[unconfirmed].Identifiers) != 0 {
		t.Errorf("identifiers of an account without any, with values = %#v, want []", byID[unconfirmed].Identifiers)
	}
}

func TestDirectoryStoreNoValuesNoDecrypt(t *testing.T) {
	t.Parallel()
	e := directoryDB(t)
	ctx := t.Context()
	a := e.fixture(t, account.StatusActive, []string{"user"}, map[string]string{"email": "ada@example.com!", "phone": "+447400123456!"})
	b := e.fixture(t, account.StatusActive, []string{"user"}, map[string]string{"email": "bob@example.com!"})
	e.opens.names.Store(0)
	e.opens.values.Store(0)
	q := app.DirectoryQuery{}
	check := func(op string, recs []app.DirectoryRecord, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		if len(recs) == 0 {
			t.Fatalf("%s: no records", op)
		}
		for _, r := range recs {
			if r.Identifiers != nil {
				t.Errorf("%s: identifiers %v without values", op, r.Identifiers)
			}
			if r.DisplayName == "" {
				t.Errorf("%s: no display name", op)
			}
		}
	}
	recs, err := e.dir.Records(ctx, []uuid.UUID{a, b}, q)
	check("records", recs, err)
	recs, err = e.dir.FindVerified(ctx, "email", "ada@example.com", q)
	check("find", recs, err)
	recs, err = e.dir.List(ctx, app.ListFilter{}, uuid.Nil, 10, q)
	check("list", recs, err)
	if n := e.opens.values.Load(); n != 0 {
		t.Errorf("opened %d identifier values without values asked", n)
	}
	if n := e.opens.names.Load(); n != 5 {
		t.Errorf("opened %d display names, want 5 (2 + 1 + 2)", n)
	}
}

func TestDirectorySearchVerifiedCurrentOnly(t *testing.T) {
	t.Parallel()
	e := directoryDB(t)
	ctx := t.Context()
	verified := e.fixture(t, account.StatusActive, nil, map[string]string{"email": "ada@example.com!", "phone": "+447400123456"})
	pending := e.fixture(t, account.StatusPending, nil, map[string]string{"email": "carol@example.com!", "phone": "+447400999999"})
	retired := e.fixture(t, account.StatusActive, nil, map[string]string{"email": "dan@example.com!"})
	e.do(t, func(ctx context.Context) error { return e.repo.RetireIdentifiers(ctx, retired) })
	q := app.DirectoryQuery{Values: true}
	for _, tc := range []struct {
		name, typ, value string
		want             []uuid.UUID
	}{
		{"verified current", "email", "ada@example.com", []uuid.UUID{verified}},
		{"pending account, verified email", "email", "carol@example.com", []uuid.UUID{pending}},
		{"unverified phone", "phone", "+447400123456", []uuid.UUID{}},
		{"pending account, unverified phone", "phone", "+447400999999", []uuid.UUID{}},
		{"retired", "email", "dan@example.com", []uuid.UUID{}},
		{"other type, same value", "phone", "ada@example.com", []uuid.UUID{}},
		{"absent", "email", "nobody@example.com", []uuid.UUID{}},
	} {
		recs, err := e.dir.FindVerified(ctx, tc.typ, tc.value, q)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if diff := cmp.Diff(tc.want, recordIDs(recs)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", tc.name, diff)
		}
	}
}

func TestDirectoryDeletedOnlyWhenIncluded(t *testing.T) {
	t.Parallel()
	e := directoryDB(t)
	ctx := t.Context()
	live := e.fixture(t, account.StatusActive, []string{"user"}, map[string]string{"email": "live@example.com!"})
	gone := e.fixture(t, account.StatusDeleted, []string{"user"}, map[string]string{"email": "gone@example.com!"})
	for _, inc := range []bool{false, true} {
		q := app.DirectoryQuery{IncludeDeleted: inc}
		want := []uuid.UUID{live}
		if inc {
			want = []uuid.UUID{live, gone}
		}
		recs, err := e.dir.Records(ctx, []uuid.UUID{live, gone}, q)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, recordIDs(recs), cmpopts.SortSlices(func(a, b uuid.UUID) bool { return a.String() < b.String() })); diff != "" {
			t.Errorf("records, include_deleted %t (-want +got):\n%s", inc, diff)
		}
		recs, err = e.dir.List(ctx, app.ListFilter{IncludeDeleted: inc}, uuid.Nil, 10, q)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, recordIDs(recs)); diff != "" {
			t.Errorf("list, include_deleted %t (-want +got):\n%s", inc, diff)
		}
		// A deleted account's identifiers are released in practice; one still verified and current
		// must not be found without include_deleted either.
		recs, err = e.dir.FindVerified(ctx, "email", "gone@example.com", q)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(recs) == 1; got != inc {
			t.Errorf("search a deleted account, include_deleted %t: found %t", inc, got)
		}
	}
}

func TestDirectoryListFilters(t *testing.T) {
	t.Parallel()
	e := directoryDB(t)
	ctx := t.Context()
	act := e.fixture(t, account.StatusActive, []string{"user"}, nil)
	adm := e.fixture(t, account.StatusActive, []string{"admin", "user"}, nil)
	sus := e.fixture(t, account.StatusSuspended, []string{"user"}, nil)
	pen := e.fixture(t, account.StatusPending, nil, nil)
	del := e.fixture(t, account.StatusDeleted, []string{"admin"}, nil)
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, id := range []uuid.UUID{act, adm, sus, pen, del} {
		e.exec(t, "UPDATE accounts SET created_at = ? WHERE id = ?", t0.Add(time.Duration(i)*time.Hour), id)
	}
	at := func(h int) *time.Time { v := t0.Add(time.Duration(h) * time.Hour); return &v }
	for _, tc := range []struct {
		name string
		f    app.ListFilter
		want []uuid.UUID
	}{
		{"none", app.ListFilter{}, []uuid.UUID{act, adm, sus, pen}},
		{"statuses any", app.ListFilter{Statuses: []account.Status{account.StatusSuspended, account.StatusPending}}, []uuid.UUID{sus, pen}},
		{"roles any", app.ListFilter{Roles: []string{"admin", "nobody"}}, []uuid.UUID{adm}},
		{"roles and statuses", app.ListFilter{Roles: []string{"user"}, Statuses: []account.Status{account.StatusActive}}, []uuid.UUID{act, adm}},
		{"unknown role", app.ListFilter{Roles: []string{"nobody"}}, []uuid.UUID{}},
		{"created from inclusive", app.ListFilter{CreatedFrom: at(1)}, []uuid.UUID{adm, sus, pen}},
		{"created to exclusive", app.ListFilter{CreatedTo: at(2)}, []uuid.UUID{act, adm}},
		{"created range", app.ListFilter{CreatedFrom: at(1), CreatedTo: at(3)}, []uuid.UUID{adm, sus}},
		{"deleted status without include_deleted", app.ListFilter{Statuses: []account.Status{account.StatusDeleted}}, []uuid.UUID{}},
		{"deleted status with include_deleted", app.ListFilter{Statuses: []account.Status{account.StatusDeleted}, IncludeDeleted: true}, []uuid.UUID{del}},
		{"admin with include_deleted", app.ListFilter{Roles: []string{"admin"}, IncludeDeleted: true}, []uuid.UUID{adm, del}},
	} {
		recs, err := e.dir.List(ctx, tc.f, uuid.Nil, 10, app.DirectoryQuery{IncludeDeleted: tc.f.IncludeDeleted})
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if diff := cmp.Diff(tc.want, recordIDs(recs)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", tc.name, diff)
		}
	}
	// Keyset: after and limit.
	recs, err := e.dir.List(ctx, app.ListFilter{}, act, 2, app.DirectoryQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]uuid.UUID{adm, sus}, recordIDs(recs)); diff != "" {
		t.Errorf("after the first, limit 2 (-want +got):\n%s", diff)
	}
}

func TestDirectoryListKeysetConcurrentInserts(t *testing.T) {
	t.Parallel()
	e := directoryDB(t)
	ctx := t.Context()
	var original []uuid.UUID
	for range 7 {
		original = append(original, e.fixture(t, account.StatusActive, []string{"user"}, nil))
	}
	seen := map[uuid.UUID]int{}
	var order []uuid.UUID
	after := uuid.Nil
	for page := 0; page < 20; page++ {
		recs, err := e.dir.List(ctx, app.ListFilter{Roles: []string{"user"}}, after, 3, app.DirectoryQuery{})
		if err != nil {
			t.Fatal(err)
		}
		if len(recs) == 0 {
			break
		}
		for _, r := range recs {
			seen[r.ID]++
			order = append(order, r.ID)
		}
		after = recs[len(recs)-1].ID
		// Two accounts arrive between pages.
		e.fixture(t, account.StatusActive, []string{"user"}, nil)
		e.fixture(t, account.StatusActive, []string{"user"}, nil)
	}
	for id, n := range seen {
		if n != 1 {
			t.Errorf("%s listed %d times", id, n)
		}
	}
	for _, id := range original {
		if seen[id] != 1 {
			t.Errorf("original account %s skipped", id)
		}
	}
	for i := 1; i < len(order); i++ {
		if order[i].String() <= order[i-1].String() {
			t.Fatalf("not ascending at %d: %s after %s", i, order[i], order[i-1])
		}
	}
}

func TestDirectoryNoWrites(t *testing.T) {
	t.Parallel()
	e := directoryDB(t)
	ctx := t.Context()
	id := e.fixture(t, account.StatusActive, []string{"user"}, map[string]string{"email": "ada@example.com!"})
	snapshot := func() string {
		var s string
		if err := e.su.QueryRowContext(ctx, `
			SELECT (SELECT string_agg(id::text || ':' || version || ':' || updated_at::text, ',' ORDER BY id) FROM accounts)
			    || '|' || (SELECT string_agg(id::text || ':' || coalesce(verified_at::text, '') || ':' || coalesce(retired_at::text, ''), ',' ORDER BY id) FROM identifiers)
			    || '|' || (SELECT count(*) FROM auth_audit) || '|' || (SELECT count(*) FROM outbox)
			    || '|' || (SELECT count(*) FROM account_roles) || '|' || (SELECT count(*) FROM totp_factors)`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := snapshot()
	q := app.DirectoryQuery{Values: true, IncludeDeleted: true}
	if _, err := e.dir.Records(ctx, []uuid.UUID{id}, q); err != nil {
		t.Fatal(err)
	}
	if _, err := e.dir.FindVerified(ctx, "email", "ada@example.com", q); err != nil {
		t.Fatal(err)
	}
	if _, err := e.dir.List(ctx, app.ListFilter{}, uuid.Nil, 5, q); err != nil {
		t.Fatal(err)
	}
	if after := snapshot(); after != before {
		t.Errorf("the directory wrote: before %s, after %s", before, after)
	}
}

// TestDirectoryListValuesPagesByAccount lists with values, so one row per identifier, and checks
// that the limit counts accounts, not rows: each page holds limit accounts, each with all its
// identifiers, and the next page starts after the last of them.
func TestDirectoryListValuesPagesByAccount(t *testing.T) {
	t.Parallel()
	e := directoryDB(t)
	ctx := t.Context()
	var want []uuid.UUID
	for i := range 4 {
		want = append(want, e.fixture(t, account.StatusActive, nil, map[string]string{
			"email": fmt.Sprintf("user%d@example.com!", i), "phone": fmt.Sprintf("+44740012345%d", i),
		}))
	}
	bare := e.fixture(t, account.StatusActive, nil, map[string]string{})
	want = append(want, bare)
	values := app.DirectoryQuery{Values: true}

	var got []uuid.UUID
	after := uuid.Nil
	for page := 0; ; page++ {
		recs, err := e.dir.List(ctx, app.ListFilter{}, after, 2, values)
		if err != nil {
			t.Fatal(err)
		}
		if page > 3 {
			t.Fatalf("still paging after %d pages", page)
		}
		if len(recs) == 0 {
			break
		}
		if len(recs) > 2 || (len(recs) < 2 && len(got)+len(recs) != len(want)) {
			t.Fatalf("page %d: %d records, want 2 (or the rest)", page, len(recs))
		}
		for _, r := range recs {
			types := []string{}
			for _, i := range r.Identifiers {
				types = append(types, i.Type)
			}
			wantTypes := []string{"email", "phone"}
			if r.ID == bare {
				wantTypes = []string{}
			}
			if diff := cmp.Diff(wantTypes, types); diff != "" {
				t.Errorf("page %d, %s: identifier types (-want +got):\n%s", page, r.ID, diff)
			}
		}
		got = append(got, recordIDs(recs)...)
		after = recs[len(recs)-1].ID
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("listed (-want +got):\n%s", diff)
	}
}

// TestDirectoryRecordsInTransaction: a record read in a transaction that locked its account has the
// changes made so far and the version the commit will set, past the events written, or by one with
// none (TDD-05 §6, TDD-06 §2); one of an account not locked keeps its stored version.
func TestDirectoryRecordsInTransaction(t *testing.T) {
	t.Parallel()
	for _, events := range []int{0, 1, 2} {
		t.Run(fmt.Sprintf("%d events", events), func(t *testing.T) {
			t.Parallel()
			e := directoryDB(t)
			outbox := postgres.NewOutbox(e.app, e.ids)
			id := e.fixture(t, account.StatusActive, []string{"user"}, nil)
			other := e.fixture(t, account.StatusActive, nil, nil)
			version := func(id uuid.UUID) int64 {
				var v int64
				if err := e.su.QueryRowContext(t.Context(), "SELECT version FROM accounts WHERE id = ?", id).Scan(&v); err != nil {
					t.Fatal(err)
				}
				return v
			}
			otherBefore := version(other)
			got := map[uuid.UUID]app.DirectoryRecord{}
			if err := e.uow.Do(t.Context(), func(ctx context.Context) error {
				if _, err := e.repo.GetForUpdate(ctx, id); err != nil {
					return err
				}
				if err := e.repo.ApplyStatus(ctx, id, account.Decision{Changed: true, Status: account.StatusBanned, Reason: "abuse"}); err != nil {
					return err
				}
				for range events {
					if err := outbox.Event(ctx, app.EventStatusChanged, id, map[string]any{}); err != nil {
						return err
					}
				}
				recs, err := e.dir.Records(ctx, []uuid.UUID{id, other}, app.DirectoryQuery{IncludeDeleted: true})
				for _, r := range recs {
					got[r.ID] = r
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if r, want := got[id], version(id); r.Version != want || r.Status != account.StatusBanned || r.StatusReason != "abuse" {
				t.Errorf("record %v (reason %q), want banned at the committed version %d", r, r.StatusReason, want)
			}
			if r := got[other]; r.Version != otherBefore {
				t.Errorf("the account not locked has version %d, want %d", r.Version, otherBefore)
			}
		})
	}
}

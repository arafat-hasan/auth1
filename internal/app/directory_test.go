package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
)

const (
	dirEmail      = "Someone@Example.com"
	dirEmailNorm  = "someone@example.com"
	dirSecretName = "Secret Display Name"
)

// dirStore is a fake app.DirectoryStore holding records by id. It records each call's query.
type dirStore struct {
	records map[uuid.UUID]app.DirectoryRecord
	order   []uuid.UUID // id ascending, for List
	// verified maps "type|normalised value" to the id holding it verified and current.
	verified map[string]uuid.UUID
	err      error
	// raw returns records as stored, identifiers and all, whatever the query: a careless store.
	raw bool

	queries []app.DirectoryQuery
	calls   []string
	after   uuid.UUID
	limit   int
	filter  app.ListFilter
}

func (s *dirStore) shape(r app.DirectoryRecord, q app.DirectoryQuery) app.DirectoryRecord {
	if !q.Values && !s.raw {
		r.Identifiers = nil
	}
	return r
}

func (s *dirStore) Records(_ context.Context, ids []uuid.UUID, q app.DirectoryQuery) ([]app.DirectoryRecord, error) {
	s.calls, s.queries = append(s.calls, "records"), append(s.queries, q)
	if s.err != nil {
		return nil, s.err
	}
	var out []app.DirectoryRecord
	for i := len(ids) - 1; i >= 0; i-- { // any order: reversed, so the use case must reorder
		if r, ok := s.records[ids[i]]; ok {
			out = append(out, s.shape(r, q))
		}
	}
	return out, nil
}

func (s *dirStore) FindVerified(_ context.Context, idType, value string, q app.DirectoryQuery) ([]app.DirectoryRecord, error) {
	s.calls, s.queries = append(s.calls, "find:"+idType+"|"+value), append(s.queries, q)
	if s.err != nil {
		return nil, s.err
	}
	id, ok := s.verified[idType+"|"+value]
	if !ok {
		return nil, nil
	}
	return []app.DirectoryRecord{s.shape(s.records[id], q)}, nil
}

func (s *dirStore) List(_ context.Context, f app.ListFilter, after uuid.UUID, limit int, q app.DirectoryQuery) ([]app.DirectoryRecord, error) {
	s.calls, s.queries = append(s.calls, "list"), append(s.queries, q)
	s.after, s.limit, s.filter = after, limit, f
	if s.err != nil {
		return nil, s.err
	}
	var out []app.DirectoryRecord
	for _, id := range s.order {
		if strings.Compare(id.String(), after.String()) > 0 && len(out) < limit {
			out = append(out, s.shape(s.records[id], q))
		}
	}
	return out, nil
}

type dirEnv struct {
	dir   *app.Directory
	store *dirStore
	audit *recordingAudit
	logs  *strings.Builder
	ids   []uuid.UUID
}

func dirID(n int) uuid.UUID {
	return uuid.MustParse(fmt.Sprintf("01900000-0000-7000-8000-%012d", n))
}

func newDirEnv(t *testing.T) *dirEnv {
	t.Helper()
	return newDirEnvTypes(t, identifier.Builtin())
}

// newDirEnvTypes is newDirEnv with the identifier types given.
func newDirEnvTypes(t *testing.T, types []identifier.Type) *dirEnv {
	t.Helper()
	registry, err := identifier.NewRegistry(types, map[string]identifier.Policy{
		"email": emailPol, "phone": phonePol,
	})
	if err != nil {
		t.Fatal(err)
	}
	verified := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	e := &dirEnv{store: &dirStore{records: map[uuid.UUID]app.DirectoryRecord{}, verified: map[string]uuid.UUID{}}, audit: &recordingAudit{}, logs: &strings.Builder{}}
	for i := 1; i <= 5; i++ {
		id := dirID(i)
		e.ids = append(e.ids, id)
		e.store.order = append(e.store.order, id)
		e.store.records[id] = app.DirectoryRecord{
			ID: id, DisplayName: dirSecretName, Status: account.StatusActive, Roles: []string{"user"}, Locale: "en",
			CreatedAt: verified, Version: 1,
			Identifiers: []app.DirectoryIdentifier{{Type: "email", Value: fmt.Sprintf("user%d@example.com", i), VerifiedAt: &verified}},
		}
	}
	e.store.verified["email|"+dirEmailNorm] = e.ids[0]
	e.dir, err = app.NewDirectory(app.DirectoryDeps{
		Store: e.store, Registry: registry, Audit: e.audit, Logger: slog.New(slog.NewJSONHandler(e.logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

var (
	plainCaller = app.ServiceCaller{ID: "spiffe://test/plain", Scopes: []string{"directory:read"}, Actor: "staff:7"}
	fullCaller  = app.ServiceCaller{ID: "reports", Scopes: []string{"directory:read", app.ScopeDirectoryIdentifiers}}
)

func TestNewDirectoryRefuses(t *testing.T) {
	t.Parallel()
	e := newDirEnv(t)
	reg, _ := identifier.NewRegistry(identifier.Builtin(), map[string]identifier.Policy{"email": emailPol})
	log := slog.New(slog.DiscardHandler)
	for name, d := range map[string]app.DirectoryDeps{
		"store":    {Registry: reg, Audit: e.audit, Logger: log},
		"registry": {Store: e.store, Audit: e.audit, Logger: log},
		"audit":    {Store: e.store, Registry: reg, Logger: log},
		"logger":   {Store: e.store, Registry: reg, Audit: e.audit},
	} {
		if _, err := app.NewDirectory(d); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("missing %s: err = %v", name, err)
		}
	}
}

// dirOps runs each operation as c and returns the records it answered.
func dirOps(t *testing.T, e *dirEnv, c app.ServiceCaller) map[string][]app.DirectoryRecord {
	t.Helper()
	ctx := context.Background()
	b, err := e.dir.BatchGet(ctx, c, []uuid.UUID{e.ids[0], e.ids[1]}, false)
	if err != nil {
		t.Fatal(err)
	}
	s, err := e.dir.Search(ctx, c, "email", dirEmail, false)
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.dir.List(ctx, c, app.ListFilter{}, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]app.DirectoryRecord{"batch-get": b.Accounts, "search": s, "list": p.Accounts}
}

func TestDirectoryValuesNeedScope(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		caller app.ServiceCaller
		values bool
	}{
		{"without directory:read:identifiers", plainCaller, false},
		{"with directory:read:identifiers", fullCaller, true},
		{"scope as actor only", app.ServiceCaller{ID: "x", Scopes: []string{"directory:read"}, Actor: app.ScopeDirectoryIdentifiers}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newDirEnv(t)
			for op, recs := range dirOps(t, e, tc.caller) {
				if len(recs) == 0 {
					t.Fatalf("%s: no records", op)
				}
				for _, r := range recs {
					if got := r.Identifiers != nil; got != tc.values {
						t.Errorf("%s: identifiers present = %t, want %t", op, got, tc.values)
					}
				}
			}
			for i, q := range e.store.queries {
				if q.Values != tc.values {
					t.Errorf("store call %s asked values = %t, want %t", e.store.calls[i], q.Values, tc.values)
				}
			}
		})
	}
}

func TestDirectoryBatchGetOrder(t *testing.T) {
	t.Parallel()
	e := newDirEnv(t)
	missing1, missing2 := dirID(98), dirID(99)
	req := []uuid.UUID{e.ids[2], missing2, e.ids[0], missing1, e.ids[4]}
	b, err := e.dir.BatchGet(context.Background(), plainCaller, req, true)
	if err != nil {
		t.Fatal(err)
	}
	var got []uuid.UUID
	for _, r := range b.Accounts {
		got = append(got, r.ID)
	}
	if diff := cmp.Diff([]uuid.UUID{e.ids[2], e.ids[0], e.ids[4]}, got); diff != "" {
		t.Errorf("accounts (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]uuid.UUID{missing2, missing1}, b.NotFound); diff != "" {
		t.Errorf("not found (-want +got):\n%s", diff)
	}
	if !e.store.queries[0].IncludeDeleted {
		t.Error("include_deleted not passed to the store")
	}
}

func TestDirectorySearchNormalises(t *testing.T) {
	t.Parallel()
	e := newDirEnv(t)
	recs, err := e.dir.Search(context.Background(), fullCaller, "email", "  "+dirEmail+" ", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].ID != e.ids[0] {
		t.Fatalf("records = %v, want the one account", recs)
	}
	if diff := cmp.Diff([]string{"find:email|" + dirEmailNorm}, e.store.calls); diff != "" {
		t.Errorf("store calls (-want +got):\n%s", diff)
	}
}

func TestDirectorySearchNotNormalised(t *testing.T) {
	t.Parallel()
	for name, in := range map[string][2]string{
		"unknown type":     {"username", "someone"},
		"bad email":        {"email", "not an address"},
		"phone no plus":    {"phone", "07400123456"},
		"phone not +44":    {"phone", "+1 202 555 0143"},
		"type with nul":    {"email\x00", dirEmail},
		"configured empty": {"", dirEmail},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newDirEnv(t)
			recs, err := e.dir.Search(context.Background(), fullCaller, in[0], in[1], false)
			if err != nil {
				t.Fatalf("err = %v, want none", err)
			}
			if recs == nil || len(recs) != 0 {
				t.Fatalf("records = %#v, want an empty, non-nil list", recs)
			}
			if len(e.store.calls) != 0 {
				t.Errorf("store called: %v", e.store.calls)
			}
			if len(e.audit.entries) != 1 || e.audit.entries[0].Details["count"] != 0 {
				t.Errorf("audit = %+v, want one entry with count 0", e.audit.entries)
			}
		})
	}
}

func TestDirectoryListPaging(t *testing.T) {
	t.Parallel()
	e := newDirEnv(t)
	ctx := context.Background()
	f := app.ListFilter{Roles: []string{"user"}}
	var seen []uuid.UUID
	cursor := ""
	for page := 0; ; page++ {
		p, err := e.dir.List(ctx, plainCaller, f, cursor, 2)
		if err != nil {
			t.Fatal(err)
		}
		if e.store.limit != 3 {
			t.Errorf("page %d: store asked for %d rows, want limit + 1 = 3", page, e.store.limit)
		}
		if len(p.Accounts) > 2 {
			t.Fatalf("page %d: %d records, want at most 2", page, len(p.Accounts))
		}
		for _, r := range p.Accounts {
			seen = append(seen, r.ID)
		}
		if p.NextCursor == "" {
			break
		}
		last, err := app.DecodeCursor(p.NextCursor, f)
		if err != nil {
			t.Fatalf("page %d: next cursor: %v", page, err)
		}
		if last != p.Accounts[len(p.Accounts)-1].ID {
			t.Errorf("page %d: cursor after %s, want the page's last id", page, last)
		}
		cursor = p.NextCursor
		if page > 5 {
			t.Fatal("no last page")
		}
	}
	if diff := cmp.Diff(e.ids, seen); diff != "" {
		t.Errorf("ids (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(f, e.store.filter); diff != "" {
		t.Errorf("filter (-want +got):\n%s", diff)
	}
}

func TestDirectoryListLastPageExact(t *testing.T) {
	t.Parallel()
	e := newDirEnv(t)
	p, err := e.dir.List(context.Background(), plainCaller, app.ListFilter{}, "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Accounts) != 5 || p.NextCursor != "" {
		t.Fatalf("got %d records, next %q; want 5 and no cursor", len(p.Accounts), p.NextCursor)
	}
}

func TestDirectoryListCursorRefused(t *testing.T) {
	t.Parallel()
	e := newDirEnv(t)
	ctx := context.Background()
	c := app.EncodeCursor(e.ids[1], app.ListFilter{Statuses: []account.Status{account.StatusActive}})
	_, err := e.dir.List(ctx, plainCaller, app.ListFilter{Statuses: []account.Status{account.StatusBanned}}, c, 2)
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != domain.CodeValidationFailed || de.Fields[0].Field != "cursor" {
		t.Fatalf("err = %v, want VALIDATION_FAILED on cursor", err)
	}
	if len(e.store.calls) != 0 {
		t.Errorf("store called: %v", e.store.calls)
	}
	want := []app.AuditEntry{{
		ActorKind: app.ActorService, ActorID: plainCaller.ID, OnBehalf: plainCaller.Actor,
		Action: app.AuditDirectoryList, Outcome: app.OutcomeFailure,
		Details: map[string]any{"code": "VALIDATION_FAILED"},
	}}
	if diff := cmp.Diff(want, e.audit.entries, cmpopts.EquateComparable(netip.Addr{})); diff != "" {
		t.Errorf("audit (-want +got):\n%s", diff)
	}
}

func TestDirectoryAudit(t *testing.T) {
	t.Parallel()
	e := newDirEnv(t)
	ctx := context.Background()
	if _, err := e.dir.BatchGet(ctx, plainCaller, []uuid.UUID{e.ids[0], dirID(99), e.ids[3]}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.dir.Search(ctx, fullCaller, "email", dirEmail, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.dir.List(ctx, fullCaller, app.ListFilter{Roles: []string{"user"}}, "", 3); err != nil {
		t.Fatal(err)
	}
	svc := func(c app.ServiceCaller, action string, details map[string]any) app.AuditEntry {
		return app.AuditEntry{ActorKind: app.ActorService, ActorID: c.ID, OnBehalf: c.Actor, Action: action,
			Outcome: app.OutcomeSuccess, Details: details}
	}
	want := []app.AuditEntry{
		svc(plainCaller, app.AuditDirectoryBatchGet, map[string]any{"count": 2, "requested": 3, "not_found": 1, "values": false}),
		svc(fullCaller, app.AuditDirectorySearch, map[string]any{"count": 1, "values": true}),
		svc(fullCaller, app.AuditDirectoryList, map[string]any{"count": 3, "values": true}),
	}
	if diff := cmp.Diff(want, e.audit.entries, cmpopts.EquateComparable(netip.Addr{})); diff != "" {
		t.Errorf("audit (-want +got):\n%s", diff)
	}
	var details []map[string]any
	for _, a := range e.audit.entries {
		details = append(details, a.Details)
	}
	raw, err := json.Marshal(details)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{dirEmailNorm, strings.ToLower(dirEmail), "example.com", dirSecretName, e.ids[0].String(), "user"} {
		if strings.Contains(strings.ToLower(string(raw)), strings.ToLower(leak)) {
			t.Errorf("audit holds %q: %s", leak, raw)
		}
	}
}

func TestDirectoryAuditFailClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ops := map[string]func(e *dirEnv) (any, error){
		"batch-get": func(e *dirEnv) (any, error) { return e.dir.BatchGet(ctx, fullCaller, []uuid.UUID{e.ids[0]}, false) },
		"search":    func(e *dirEnv) (any, error) { return e.dir.Search(ctx, fullCaller, "email", dirEmail, false) },
		"list":      func(e *dirEnv) (any, error) { return e.dir.List(ctx, fullCaller, app.ListFilter{}, "", 2) },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newDirEnv(t)
			e.audit.err = errors.New("audit down")
			got, err := op(e)
			var de *domain.Error
			if !errors.As(err, &de) || de.Code != domain.CodeUnavailable {
				t.Fatalf("err = %v, want UNAVAILABLE", err)
			}
			if s := fmt.Sprint(got); strings.Contains(s, e.ids[0].String()) {
				t.Errorf("answered records with the audit down: %s", s)
			}
			logs := e.logs.String()
			if !strings.Contains(logs, "audit write failed") || !strings.Contains(logs, "audit down") {
				t.Errorf("lost audit entry not logged: %q", logs)
			}
			for _, leak := range []string{"user1@example.com", dirEmailNorm, dirSecretName} {
				if strings.Contains(logs, leak) {
					t.Errorf("log holds %q: %s", leak, logs)
				}
			}
		})
	}
}

func TestDirectoryStoreFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ops := map[string]struct {
		action string
		run    func(e *dirEnv) error
	}{
		"batch-get": {app.AuditDirectoryBatchGet, func(e *dirEnv) error {
			_, err := e.dir.BatchGet(ctx, plainCaller, []uuid.UUID{e.ids[0]}, false)
			return err
		}},
		"search": {app.AuditDirectorySearch, func(e *dirEnv) error {
			_, err := e.dir.Search(ctx, plainCaller, "email", dirEmail, false)
			return err
		}},
		"list": {app.AuditDirectoryList, func(e *dirEnv) error {
			_, err := e.dir.List(ctx, plainCaller, app.ListFilter{}, "", 2)
			return err
		}},
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newDirEnv(t)
			down := errors.New("connection lost")
			e.store.err = down
			if err := op.run(e); !errors.Is(err, down) {
				t.Fatalf("err = %v, want the store's", err)
			}
			want := []app.AuditEntry{{
				ActorKind: app.ActorService, ActorID: plainCaller.ID, OnBehalf: plainCaller.Actor, Action: op.action,
				Outcome: app.OutcomeFailure, Details: map[string]any{"code": string(domain.CodeUnavailable)},
			}}
			if diff := cmp.Diff(want, e.audit.entries, cmpopts.EquateComparable(netip.Addr{})); diff != "" {
				t.Errorf("audit (-want +got):\n%s", diff)
			}
		})
	}
}

// TestDirectoryStoreFailureAuditLost checks that a failed read whose failure entry is lost too
// still answers the read's error, and logs the lost entry.
func TestDirectoryStoreFailureAuditLost(t *testing.T) {
	t.Parallel()
	e := newDirEnv(t)
	down := errors.New("connection lost")
	e.store.err, e.audit.err = down, errors.New("audit down")
	if _, err := e.dir.BatchGet(context.Background(), plainCaller, []uuid.UUID{e.ids[0]}, false); !errors.Is(err, down) {
		t.Fatalf("err = %v, want the store's", err)
	}
	if !strings.Contains(e.logs.String(), "audit write failed") {
		t.Errorf("lost audit entry not logged: %q", e.logs.String())
	}
}

// failingEmail is the email type with a Normalise that fails with err.
type failingEmail struct {
	identifier.Email
	err error
}

func (f failingEmail) Normalise(string, identifier.Policy) (string, error) { return "", f.err }

func TestDirectorySearchNormaliseErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("IDENTIFIER_NOT_ALLOWED finds none", func(t *testing.T) {
		t.Parallel()
		e := newDirEnvTypes(t, []identifier.Type{failingEmail{err: &domain.Error{Code: domain.CodeIdentifierNotAllowed}}, identifier.Phone{}})
		recs, err := e.dir.Search(ctx, plainCaller, "email", dirEmail, false)
		if err != nil || len(recs) != 0 {
			t.Fatalf("Search = %v, %v; want none", recs, err)
		}
		if len(e.audit.entries) != 1 || e.audit.entries[0].Outcome != app.OutcomeSuccess {
			t.Errorf("audit = %+v, want one success", e.audit.entries)
		}
	})
	for name, tc := range map[string]struct {
		err  error
		code domain.Code
	}{
		"another code":       {&domain.Error{Code: domain.CodeValidationFailed}, domain.CodeValidationFailed},
		"not a domain error": {errors.New("broken type"), domain.CodeUnavailable},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newDirEnvTypes(t, []identifier.Type{failingEmail{err: tc.err}, identifier.Phone{}})
			if _, err := e.dir.Search(ctx, plainCaller, "email", dirEmail, false); !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
			if len(e.store.calls) != 0 {
				t.Errorf("store called: %v", e.store.calls)
			}
			want := map[string]any{"code": string(tc.code)}
			if len(e.audit.entries) != 1 || e.audit.entries[0].Outcome != app.OutcomeFailure ||
				!cmp.Equal(want, e.audit.entries[0].Details) {
				t.Errorf("audit = %+v, want one failure with %v", e.audit.entries, want)
			}
		})
	}
}

func TestDirectoryListLimitBelowOne(t *testing.T) {
	t.Parallel()
	for _, limit := range []int{0, -1} {
		e := newDirEnv(t)
		_, err := e.dir.List(context.Background(), plainCaller, app.ListFilter{}, "", limit)
		var de *domain.Error
		if !errors.As(err, &de) || de.Code != domain.CodeValidationFailed || len(de.Fields) != 1 || de.Fields[0].Field != "limit" {
			t.Fatalf("limit %d: err = %v, want VALIDATION_FAILED on limit", limit, err)
		}
		if len(e.store.calls) != 0 {
			t.Errorf("limit %d: store called: %v", limit, e.store.calls)
		}
		if len(e.audit.entries) != 1 || e.audit.entries[0].Outcome != app.OutcomeFailure {
			t.Errorf("limit %d: audit = %+v, want one failure", limit, e.audit.entries)
		}
	}
}

// TestDirectoryShapesIdentifiers checks that the use case, not the store, decides whether records
// carry identifiers: none for a caller without the scope even from a careless store, and an empty
// list, not none, for a caller with it whose account has no identifiers.
func TestDirectoryShapesIdentifiers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newDirEnv(t)
	e.store.raw = true
	bare := e.store.records[e.ids[1]]
	bare.Identifiers = nil
	e.store.records[e.ids[1]] = bare
	for name, c := range map[string]app.ServiceCaller{"plain": plainCaller, "full": fullCaller} {
		b, err := e.dir.BatchGet(ctx, c, []uuid.UUID{e.ids[0], e.ids[1]}, false)
		if err != nil {
			t.Fatal(err)
		}
		p, err := e.dir.List(ctx, c, app.ListFilter{}, "", 2)
		if err != nil {
			t.Fatal(err)
		}
		s, err := e.dir.Search(ctx, c, "email", dirEmail, false)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range append(append(b.Accounts, p.Accounts...), s...) {
			switch {
			case name == "plain" && r.Identifiers != nil:
				t.Errorf("plain caller: %s carries identifiers", r.ID)
			case name == "full" && r.Identifiers == nil:
				t.Errorf("full caller: %s carries no identifier list", r.ID)
			}
		}
	}
}

func TestDirectoryRecordRedacts(t *testing.T) {
	t.Parallel()
	e := newDirEnv(t)
	b, err := e.dir.BatchGet(context.Background(), fullCaller, []uuid.UUID{e.ids[0]}, false)
	if err != nil {
		t.Fatal(err)
	}
	if b.Accounts[0].Identifiers[0].Value == "" || b.Accounts[0].DisplayName == "" {
		t.Fatal("record carries no values to redact")
	}
	p := app.DirectoryPage{Accounts: b.Accounts, NextCursor: "c"}
	var logs strings.Builder
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("x", "batch", b, "record", b.Accounts[0], "page", p)
	j, err := json.Marshal(map[string]any{"batch": b, "page": p})
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{fmt.Sprint(b), fmt.Sprintf("%+v %#v %v", b, p, b.Accounts[0]), logs.String(), string(j)} {
		for _, leak := range []string{"user1@example.com", dirSecretName} {
			if strings.Contains(out, leak) {
				t.Errorf("output holds %q: %s", leak, out)
			}
		}
	}
}

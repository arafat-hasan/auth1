package app_test

// Account control on PostgreSQL (TDD-05 §6): the real repositories and app.Idempotency, called as
// a service would, with a render that keeps the record.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

// cmpEmpty treats a nil and an empty list alike.
var cmpEmpty = cmpopts.EquateEmpty()

const ctlCaller = "spiffe://cluster.local/ns/test/sa/backoffice"

// ctlActor is the actor of the events of a write by ctlCaller, as JSON.
var ctlActor = map[string]any{"kind": "service", "id": ctlCaller, "on_behalf_of": "staff:7f3c"}

type controlEnv struct {
	*refreshEnv
	deps app.AccountControlDeps
	opts app.AccountControlOptions
	ctl  *app.AccountControl
}

func newControlEnv(t *testing.T) *controlEnv {
	t.Helper()
	e := &controlEnv{refreshEnv: newRefreshEnv(t)}
	e.deps = controlDeps(t, e.mfaEnv)
	e.opts = app.AccountControlOptions{ReasonCodes: []string{"abuse", "fraud"},
		Roles: []string{"member", "auditor", "admin"}, RevokeOnRoleRemoval: true}
	e.build(t)
	return e
}

// controlDeps are account control's dependencies on m's database, for a test of another environment
// too.
func controlDeps(t *testing.T, m *mfaEnv) app.AccountControlDeps {
	t.Helper()
	idem, err := app.NewIdempotency(m.uow, m.uow, postgres.NewIdempotencyKeys(m.db, m.fc), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return app.AccountControlDeps{Idempotency: idem, Accounts: m.repo, Flows: m.flows, Sessions: postgres.NewSessions(m.db, m.fc),
		Outbox: postgres.NewOutbox(m.db, system.UUIDv7{}), Notices: m.sfDeps.Notices,
		Records: postgres.NewDirectory(m.db, m.fc, m.bidx), Audit: m.audit, Clock: m.clock,
		Logger: slog.New(slog.NewTextHandler(m.logs, nil))}
}

func (e *controlEnv) build(t *testing.T) {
	t.Helper()
	var err error
	if e.ctl, err = app.NewAccountControl(e.deps, e.opts); err != nil {
		t.Fatal(err)
	}
}

// write is a write by ctlCaller under key; same names the request, so two of one name replay.
func write(key, same string) app.ServiceWrite {
	return app.ServiceWrite{Caller: app.ServiceCaller{ID: ctlCaller, Actor: "staff:7f3c"},
		Request: app.IdempotencyRequest{Caller: "workload:" + ctlCaller, Key: key, Hash: hashOf(same)}}
}

// result is what a write rendered: the record or the refusal, and the response.
type result struct {
	rec  app.DirectoryRecord
	err  error
	resp app.IdempotentResponse
}

func (r *result) refusal(err error) app.IdempotentResponse {
	r.err = err
	var de *domain.Error
	if !errors.As(err, &de) || de.Code == domain.CodeUnavailable {
		return app.IdempotentResponse{Status: 503}
	}
	return app.IdempotentResponse{Status: 409, Body: []byte(de.Code)}
}

func (r *result) record(rec app.DirectoryRecord, err error) (app.IdempotentResponse, error) {
	if err != nil {
		return r.refusal(err), nil
	}
	r.rec = rec
	return app.IdempotentResponse{Status: 200, Body: fmt.Appendf(nil, "%s %d", rec.Status, rec.Version)}, nil
}

func (r *result) empty(err error) (app.IdempotentResponse, error) {
	if err != nil {
		return r.refusal(err), nil
	}
	return app.IdempotentResponse{Status: 204}, nil
}

func (e *controlEnv) setStatus(t *testing.T, w app.ServiceWrite, cmd app.SetStatus) result {
	t.Helper()
	var r result
	var err error
	if r.resp, err = e.ctl.SetStatus(t.Context(), w, cmd, r.record); err != nil {
		t.Fatalf("SetStatus: %v", err)
	}
	return r
}

// put puts the account in status in SQL, with the reason a restricted one needs.
func (e *controlEnv) put(t *testing.T, id uuid.UUID, s account.Status) {
	t.Helper()
	var reason *string
	if account.Restricted(s) {
		reason = strPtr("abuse")
	}
	e.exec(t, "UPDATE accounts SET status = ?, status_reason = ? WHERE id = ?", string(s), reason, id)
}

// allEvents returns the types of the account's events, in order.
func (e *controlEnv) allEvents(t *testing.T, id uuid.UUID) []string {
	t.Helper()
	var raw []byte
	if err := e.su.QueryRowContext(t.Context(), `SELECT coalesce(json_agg(type ORDER BY account_version), '[]')
		FROM outbox WHERE destination = 'event' AND subject = ?`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestT25StatusCells: each cell of SDD §8.1 for the statuses PUT may ask for (T-25): the answer,
// what is stored, the event, the audit and the version.
func TestT25StatusCells(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	until := e.clock.Now().Add(24 * time.Hour)
	const refused, noop, allowed = "refused", "no-op", "allowed"
	table := map[account.Status][3]string{ // to active, suspended, banned
		account.StatusPending:   {refused, refused, refused},
		account.StatusActive:    {noop, allowed, allowed},
		account.StatusSuspended: {allowed, allowed, allowed},
		account.StatusBanned:    {allowed, allowed, allowed},
		account.StatusDeleted:   {refused, refused, refused},
	}
	for _, from := range account.Statuses() {
		for i, to := range []account.Status{account.StatusActive, account.StatusSuspended, account.StatusBanned} {
			t.Run(string(from)+" to "+string(to), func(t *testing.T) {
				id := e.newAccount(t, fmt.Sprintf("%s-%s@example.org", from, to), false)
				e.put(t, id, from)
				before := e.version(t, id)
				cmd := app.SetStatus{AccountID: id, Change: account.Change{To: to}}
				if to != account.StatusActive {
					cmd.Change.ReasonCode = "fraud"
				}
				if to == account.StatusSuspended {
					cmd.Change.Until = &until
				}
				kind := table[from][i]
				r := e.setStatus(t, write(string(from)+string(to), "x"), cmd)

				stored, err := e.repo.Get(t.Context(), id)
				if err != nil {
					t.Fatal(err)
				}
				var wantEvents []string
				var wantAudit map[string]any
				switch kind {
				case refused:
					if codeOf(r.err) != domain.CodeStatusTransitionInvalid || stored.Status != from || stored.Version != before {
						t.Errorf("answer %v, stored %s at %d; want STATUS_TRANSITION_INVALID and %s at %d", r.err, stored.Status, stored.Version, from, before)
					}
					wantAudit = map[string]any{"outcome": "failure", "code": "STATUS_TRANSITION_INVALID"}
				default:
					if r.err != nil || r.rec.ID != id || r.rec.Status != to || stored.Status != to || r.rec.Identifiers != nil {
						t.Fatalf("answer %v, %v, stored %s; want %s without identifiers", r.rec, r.err, stored.Status, to)
					}
					if stored.Version != before+1 || r.rec.Version != stored.Version {
						t.Errorf("version %d, answered %d; want %d", stored.Version, r.rec.Version, before+1)
					}
					if stored.StatusReason != cmd.Change.ReasonCode || r.rec.StatusReason != cmd.Change.ReasonCode ||
						(stored.StatusUntil != nil) != (to == account.StatusSuspended) {
						t.Errorf("stored reason %q, until %v", stored.StatusReason, stored.StatusUntil)
					}
					wantAudit = map[string]any{"outcome": "success", "from": string(from), "to": string(to),
						"changed": kind == allowed, "revoke_sessions": false, "sessions_revoked": float64(0)}
					if to != account.StatusActive {
						wantAudit["reason_code"] = "fraud"
					}
					if to == account.StatusSuspended {
						wantAudit["until"] = until.Format(time.RFC3339Nano)
					}
				}
				if kind == allowed {
					wantEvents = []string{app.EventStatusChanged}
					ev := e.events(t, id, app.EventStatusChanged)
					want := map[string]any{"account_id": id.String(), "status": string(to), "previous_status": string(from),
						"sessions_revoked": false, "actor": ctlActor}
					if to != account.StatusActive {
						want["reason_code"] = "fraud"
					}
					if to == account.StatusSuspended {
						want["until"] = until.Format(time.RFC3339Nano)
					}
					if len(ev) == 1 {
						if diff := cmp.Diff(want, ev[0].Data); diff != "" {
							t.Errorf("event (-want +got):\n%s", diff)
						}
					}
				}
				if diff := cmp.Diff(wantEvents, e.allEvents(t, id), cmpEmpty); diff != "" {
					t.Errorf("events (-want +got):\n%s", diff)
				}
				audits := e.audits(t, "account.set_status")
				if diff := cmp.Diff(wantAudit, audits[len(audits)-1]); diff != "" {
					t.Errorf("audit (-want +got):\n%s", diff)
				}
			})
		}
	}
}

// TestSetStatusValidation: an invalid change is VALIDATION_FAILED on its field and writes nothing;
// deleted is not a status PUT may ask for: closing has its own operation.
func TestSetStatusValidation(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	past, future := e.clock.Now().Add(-time.Second), e.clock.Now().Add(time.Hour)
	id := e.user.ID
	before := e.version(t, id)
	for i, tc := range []struct {
		change      account.Change
		field, code string
	}{
		{account.Change{To: account.StatusSuspended}, "reason_code", domain.FieldRequired},
		{account.Change{To: account.StatusSuspended, ReasonCode: "whim"}, "reason_code", domain.FieldUnknown},
		{account.Change{To: account.StatusActive, ReasonCode: "abuse"}, "reason_code", domain.FieldNotAllowed},
		{account.Change{To: account.StatusSuspended, ReasonCode: "abuse", Until: &past}, "until", domain.FieldNotFuture},
		{account.Change{To: account.StatusBanned, ReasonCode: "abuse", Until: &future}, "until", domain.FieldNotAllowed},
		{account.Change{To: account.StatusPending}, "status", domain.FieldNotAllowed},
		{account.Change{To: account.StatusDeleted}, "status", domain.FieldNotAllowed},
		{account.Change{To: "frozen"}, "status", domain.FieldUnknown},
	} {
		r := e.setStatus(t, write(fmt.Sprint(i), "x"), app.SetStatus{AccountID: id, Change: tc.change})
		var de *domain.Error
		if !errors.As(r.err, &de) || de.Code != domain.CodeValidationFailed ||
			!cmp.Equal(de.Fields, []domain.FieldError{{Field: tc.field, Code: tc.code}}) {
			t.Errorf("%+v: %v, want VALIDATION_FAILED on %s (%s)", tc.change, r.err, tc.field, tc.code)
		}
	}
	a, err := e.repo.Get(t.Context(), id)
	if err != nil || a.Status != account.StatusActive || a.Version != before || len(e.allEvents(t, id)) != 0 {
		t.Errorf("after refusals: %s at %d, %v; want active at %d and no event", a.Status, a.Version, err, before)
	}
	r := e.setStatus(t, write("gone", "x"), app.SetStatus{AccountID: uuid.New(), Change: account.Change{To: account.StatusActive}})
	if codeOf(r.err) != domain.CodeNotFound {
		t.Errorf("unknown account: %v, want NOT_FOUND", r.err)
	}
}

// TestSetStatusRevokes: a status change leaves the sessions alone unless asked (SDD D-5); asked, it
// revokes every one and says so after its own event, on a no-op too, and with none live is silent.
func TestSetStatusRevokes(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	id := e.user.ID
	ban := account.Change{To: account.StatusBanned, ReasonCode: "abuse"}
	a, b := e.login(t, "web"), e.login(t, "native")

	e.setStatus(t, write("1", "x"), app.SetStatus{AccountID: id, Change: ban})
	if got := e.revokeReason(t, a); got != "" {
		t.Fatalf("a ban that did not ask revoked the session (%s)", got)
	}
	r := e.setStatus(t, write("2", "x"), app.SetStatus{AccountID: id, Change: ban, RevokeSessions: true})
	if e.revokeReason(t, a) != "status_change" || e.revokeReason(t, b) != "status_change" {
		t.Error("revoke_sessions left a session live, or for another reason")
	}
	want := []string{app.EventStatusChanged, app.EventStatusChanged, app.EventSessionsRevoked}
	if diff := cmp.Diff(want, e.allEvents(t, id)); diff != "" {
		t.Errorf("events (-want +got):\n%s", diff)
	}
	if ev := e.events(t, id, app.EventStatusChanged); len(ev) != 2 || ev[1].Data["sessions_revoked"] != true {
		t.Errorf("status events %v, want the second to say sessions_revoked", ev)
	}
	revoked := e.events(t, id, app.EventSessionsRevoked)
	if len(revoked) != 1 || revoked[0].Data["reason"] != "status_change" || revoked[0].Data["count"] != float64(2) ||
		revoked[0].Version != r.rec.Version || r.rec.Version != e.version(t, id) {
		t.Errorf("sessions event %v, answer at version %d, stored %d", revoked, r.rec.Version, e.version(t, id))
	}

	a2 := e.audits(t, "account.set_status")
	if len(a2) != 2 || a2[0]["revoke_sessions"] != false || a2[0]["sessions_revoked"] != float64(0) ||
		a2[1]["revoke_sessions"] != true || a2[1]["sessions_revoked"] != float64(2) {
		t.Errorf("audits %v, want none asked, then 2 sessions revoked", a2)
	}

	// None live: no sessions event.
	e.setStatus(t, write("3", "x"), app.SetStatus{AccountID: id, Change: account.Change{To: account.StatusActive}, RevokeSessions: true})
	if n := len(e.events(t, id, app.EventSessionsRevoked)); n != 1 {
		t.Errorf("%d sessions events after revoking none, want still 1", n)
	}
	// A no-op still revokes.
	c := e.login(t, "web")
	e.setStatus(t, write("4", "x"), app.SetStatus{AccountID: id, Change: account.Change{To: account.StatusActive}, RevokeSessions: true})
	if e.revokeReason(t, c) != "status_change" || len(e.events(t, id, app.EventStatusChanged)) != 3 ||
		len(e.events(t, id, app.EventSessionsRevoked)) != 2 {
		t.Errorf("no-op with revoke_sessions: session %q, events %v", e.revokeReason(t, c), e.allEvents(t, id))
	}
	if n := len(e.notices(t, "notice_sessions_revoked")); n != 0 {
		t.Errorf("%d notices for a status change, want none", n)
	}
}

// gate stops the first call that passes through it, inside its transaction, until release.
type gate struct {
	once              sync.Once
	entered, released chan struct{}
	open              func()
}

func newGate(t *testing.T) *gate {
	g := &gate{entered: make(chan struct{}), released: make(chan struct{})}
	g.open = sync.OnceFunc(func() { close(g.released) })
	t.Cleanup(g.open)
	return g
}

func (g *gate) pass() {
	g.once.Do(func() {
		close(g.entered)
		<-g.released
	})
}

// waitEntered waits for the first call to stop at the gate, holding its locks.
func (g *gate) waitEntered(t *testing.T) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("nothing reached the gate")
	}
}

// inTurn runs first until it stops at g, holding its locks, starts second and, once that waits for a
// lock, lets both end.
func (e *mfaEnv) inTurn(t *testing.T, g *gate, first, second func()) {
	t.Helper()
	var wg sync.WaitGroup
	wg.Go(first)
	g.waitEntered(t)
	wg.Go(second)
	e.waitForLockWaiter(t)
	g.open()
	wg.Wait()
}

// gatedAudit stops the first write at the gate.
type gatedAudit struct {
	app.AuditWriter
	*gate
}

func (a gatedAudit) Write(ctx context.Context, e app.AuditEntry) error {
	a.pass()
	return a.AuditWriter.Write(ctx, e)
}

// waitForLockWaiter waits until a backend on the test's database waits for a lock.
func (e *mfaEnv) waitForLockWaiter(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		var n int
		if err := e.su.QueryRowContext(t.Context(), `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
	}
	t.Fatal("nothing waited for a lock")
}

// failingAudit fails while err is set.
type failingAudit struct {
	app.AuditWriter
	err error
}

func (a *failingAudit) Write(ctx context.Context, e app.AuditEntry) error {
	if a.err != nil {
		return a.err
	}
	return a.AuditWriter.Write(ctx, e)
}

// TestAccountControlUnaudited: a write whose success entry cannot be written is a failure that
// changes nothing and keeps its key free: the retry applies.
func TestAccountControlUnaudited(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	audit := &failingAudit{AuditWriter: e.audit}
	e.deps.Audit = audit
	e.build(t)
	id := e.user.ID
	s := e.login(t, "web")
	before := e.version(t, id)
	var r result
	ops := []struct {
		name string
		run  func() (app.IdempotentResponse, error)
	}{
		{"roles", func() (app.IdempotentResponse, error) {
			return e.ctl.SetRoles(t.Context(), write("roles", "x"), app.SetRoles{AccountID: id, Roles: []string{"admin"}}, r.record)
		}},
		{"sessions", func() (app.IdempotentResponse, error) {
			return e.ctl.RevokeSessions(t.Context(), write("sessions", "x"), id, r.empty)
		}},
		{"status", func() (app.IdempotentResponse, error) {
			return e.ctl.SetStatus(t.Context(), write("status", "x"), app.SetStatus{AccountID: id,
				Change: account.Change{To: account.StatusBanned, ReasonCode: "abuse"}, RevokeSessions: true}, r.record)
		}},
	}
	audit.err = errors.New("audit gone")
	for _, op := range ops {
		if _, err := op.run(); !errors.Is(err, audit.err) {
			t.Errorf("%s: %v, want the audit's failure", op.name, err)
		}
	}
	a, err := e.repo.Get(t.Context(), id)
	if err != nil || a.Status != account.StatusActive || a.Version != before || e.revokeReason(t, s) != "" ||
		len(e.allEvents(t, id)) != 0 || len(e.notices(t, "notice_sessions_revoked")) != 0 || len(e.grants(t, id)) != 1 {
		t.Errorf("after the failures: %s at %d (%v), session %q, events %v, roles %v; want nothing changed",
			a.Status, a.Version, err, e.revokeReason(t, s), e.allEvents(t, id), e.grants(t, id))
	}
	audit.err = nil
	for _, op := range ops {
		if resp, err := op.run(); err != nil || resp.Status > 299 {
			t.Errorf("%s again: %v, %v; want it applied", op.name, resp, err)
		}
	}
}

// TestSetStatusConcurrent: a change that comes while another holds the account waits for it: its
// event's previous_status is the other's status, and the versions follow.
func TestSetStatusConcurrent(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	id := e.user.ID
	before := e.version(t, id)
	g := newGate(t)
	e.deps.Audit = gatedAudit{e.audit, g}
	e.build(t)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	set := func(i int, to account.Status) {
		wg.Go(func() {
			var r result
			_, errs[i] = e.ctl.SetStatus(context.Background(), write(string(to), "x"),
				app.SetStatus{AccountID: id, Change: account.Change{To: to, ReasonCode: "abuse"}}, r.record)
		})
	}
	set(0, account.StatusBanned)
	g.waitEntered(t)
	set(1, account.StatusSuspended)
	e.waitForLockWaiter(t)
	g.open()
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	ev := e.events(t, id, app.EventStatusChanged)
	if len(ev) != 2 || ev[0].Data["previous_status"] != "active" || ev[1].Data["previous_status"] != "banned" ||
		ev[0].Version != before+1 || ev[1].Version != before+2 {
		t.Errorf("events %v, want a chain from active at versions %d and %d", ev, before+1, before+2)
	}
}

// TestSetStatusReplay: a retry applies nothing and answers the first response, even after the
// account changed again (I-9); the key with another request is refused and audited.
func TestSetStatusReplay(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	id := e.user.ID
	suspend := app.SetStatus{AccountID: id, Change: account.Change{To: account.StatusSuspended, ReasonCode: "abuse"}}
	first := e.setStatus(t, write("k", "suspend"), suspend)
	e.setStatus(t, write("k2", "activate"), app.SetStatus{AccountID: id, Change: account.Change{To: account.StatusActive}})
	before, audits := e.version(t, id), len(e.audits(t, "account.set_status"))

	again := e.setStatus(t, write("k", "suspend"), suspend)
	if diff := cmp.Diff(first.resp.Body, again.resp.Body); diff != "" || again.resp.Status != 200 {
		t.Errorf("replay %d (-first +replay):\n%s", again.resp.Status, diff)
	}
	if v := e.version(t, id); v != before || len(e.events(t, id, app.EventStatusChanged)) != 2 ||
		len(e.audits(t, "account.set_status")) != audits {
		t.Errorf("the replay wrote something: version %d, want %d", v, before)
	}

	var r result
	_, err := e.ctl.SetStatus(t.Context(), write("k", "other"), suspend, r.record)
	if codeOf(err) != domain.CodeIdempotencyKeyReused {
		t.Errorf("reused key: %v", err)
	}
	last := e.audits(t, "account.set_status")
	if got := last[len(last)-1]; got["code"] != "IDEMPOTENCY_KEY_REUSED" || got["outcome"] != "failure" {
		t.Errorf("audit %v, want the reused key", got)
	}
}

// TestNewAccountControlRefuses: a missing dependency is named.
func TestNewAccountControlRefuses(t *testing.T) {
	t.Parallel()
	if _, err := app.NewAccountControl(app.AccountControlDeps{}, app.AccountControlOptions{}); err == nil {
		t.Error("NewAccountControl without dependencies = nil error")
	}
}

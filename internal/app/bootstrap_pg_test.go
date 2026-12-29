package app_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
)

const (
	bootOne = "ada.lovelace@example.org"
	bootTwo = "alan.turing@example.org"
)

// bootEnv is inviteEnv with the parts of a bootstrap on the client admin.
type bootEnv struct {
	*inviteEnv
	bdeps app.BootstrapDeps
	bopts app.BootstrapOptions
}

// bootEmails are the addresses of a file with one on each line.
func bootEmails(values ...string) []app.BootstrapEmail {
	var out []app.BootstrapEmail
	for i, v := range values {
		out = append(out, app.BootstrapEmail{Value: v, Line: i + 1})
	}
	return out
}

func newBootEnv(t *testing.T, emails ...string) *bootEnv {
	t.Helper()
	e := &bootEnv{inviteEnv: newInviteEnv(t, false)}
	e.bdeps = app.BootstrapDeps{
		Store: postgres.NewBootstrap(e.db, e.bidx), Index: e.bidx, Logger: e.regDeps.Logger,
		RequestHash: func(method, path string, body []byte) ([]byte, error) {
			h := sha256.Sum256([]byte(method + "\x00" + path + "\x00" + string(body)))
			return h[:], nil
		},
	}
	e.bopts = app.BootstrapOptions{Emails: bootEmails(emails...), Roles: []string{"admin"}, ClientID: "admin"}
	return e
}

// run runs one bootstrap, built afresh as a start-up does.
func (e *bootEnv) run(t *testing.T) error {
	t.Helper()
	d := e.bdeps
	d.Invitations = e.inv
	b, err := app.NewBootstrap(d, e.bopts)
	if err != nil {
		t.Fatal(err)
	}
	return b.Run(context.Background())
}

// mustRun runs a bootstrap that must succeed.
func (e *bootEnv) mustRun(t *testing.T) {
	t.Helper()
	if err := e.run(t); err != nil {
		t.Fatalf("Run = %v", err)
	}
}

// invited returns how many invitation messages were written for email's accounts.
func (e *bootEnv) invited(t *testing.T, email string) int {
	t.Helper()
	bidx, err := e.bidx.Compute("email", []byte(email))
	if err != nil {
		t.Fatal(err)
	}
	return e.count(t, `SELECT count(*) FROM challenge_sends s JOIN challenges c ON c.id = s.challenge_id
		JOIN identifiers i ON i.id = c.identifier_id WHERE c.purpose = 'invitation' AND i.value_bidx = ?`, bidx)
}

// accountOf returns the account holding email.
func (e *bootEnv) accountOf(t *testing.T, email string) uuid.UUID {
	t.Helper()
	ids, err := e.repo.FindCurrent(t.Context(), "email", email)
	if err != nil || len(ids) != 1 {
		t.Fatalf("%d accounts, %v; want 1", len(ids), err)
	}
	return ids[0].AccountID
}

// TestBootstrapInvites: an empty deployment's bootstrap invites every email once, as auth1 itself,
// named by its local part in the default locale (SDD D-11, P-2, P-6); a second start sends nothing.
func TestBootstrapInvites(t *testing.T) {
	t.Parallel()
	e := newBootEnv(t, bootOne, bootTwo)
	e.mustRun(t)
	for email, name := range map[string]string{bootOne: "ada.lovelace", bootTwo: "alan.turing"} {
		id := e.accountOf(t, email)
		a, err := e.repo.Get(t.Context(), id)
		if err != nil || a.DisplayName != name || a.Locale != "en-GB" || a.RegisteredVia != "invitation" || a.Status != "pending" {
			t.Errorf("account = %q in %s via %s, %s, %v", a.DisplayName, a.Locale, a.RegisteredVia, a.Status, err)
		}
		roles, err := e.repo.Roles(t.Context(), id)
		if err != nil || len(roles) != 1 || roles[0].Name != "admin" || roles[0].GrantedBy != "system:bootstrap" {
			t.Errorf("roles = %+v, %v; want admin by system:bootstrap", roles, err)
		}
		if f := e.flowOf(t, id); f.ClientID != "admin" {
			t.Errorf("flow on %s; want admin", f.ClientID)
		}
	}
	if n := e.count(t, `SELECT count(*) FROM auth_audit WHERE action = 'invitation.create' AND actor_kind = 'system'
		AND actor_id = 'bootstrap' AND outcome = 'success'`); n != 2 {
		t.Errorf("%d audits; want 2", n)
	}
	before := tables(t, e.su)
	e.mustRun(t)
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a second start changed the tables:\n%s", diff)
	}
	e.checkNoPersonal(t, bootOne, bootTwo, "ada.lovelace", "alan.turing")
}

// TestBootstrapHolder: only an account past pending and not deleted that holds a bootstrap role
// ends the bootstrap (P-1).
func TestBootstrapHolder(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		status, role string
		want         int
	}{
		"active": {"active", "admin", 0}, "suspended": {"suspended", "admin", 0}, "banned": {"banned", "admin", 0},
		"pending": {"pending", "admin", 1}, "deleted": {"deleted", "admin", 1}, "another role": {"active", "member", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newBootEnv(t, bootOne)
			id := e.registeredElsewhere(t, "email", "holder@example.org")
			e.exec(t, "UPDATE account_roles SET role = ? WHERE account_id = ?", tc.role, id)
			e.exec(t, `UPDATE accounts SET status = ?, status_reason = CASE WHEN ? IN ('suspended', 'banned')
				THEN 'admin_action' END WHERE id = ?`, tc.status, tc.status, id)
			e.mustRun(t)
			if n := e.invited(t, bootOne); n != tc.want {
				t.Errorf("invited %d times; want %d", n, tc.want)
			}
		})
	}
}

// failingRecords fails the reads whose number is in fail, so that invitation rolls back.
type failingRecords struct {
	app.DirectoryStore
	fail  []int
	calls int
}

func (r *failingRecords) Records(ctx context.Context, ids []uuid.UUID, q app.DirectoryQuery) ([]app.DirectoryRecord, error) {
	r.calls++
	if slices.Contains(r.fail, r.calls) {
		return nil, errors.New("the store went away")
	}
	return r.DirectoryStore.Records(ctx, ids, q)
}

// TestBootstrapAfterCrash: when one invitation of the list fails, the others still go and the run
// fails; the next start invites only the one left out, although a pending account already holds
// the role (P-1).
func TestBootstrapAfterCrash(t *testing.T) {
	t.Parallel()
	for name, n := range map[string]int{"first": 1, "second": 2} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newBootEnv(t, bootOne, bootTwo)
			e.ideps.Records = &failingRecords{DirectoryStore: e.records, fail: []int{n}}
			e.build(t)
			if err := e.run(t); err == nil {
				t.Fatal("a run with a failed invitation succeeded, so nothing would retry it")
			}
			if got := e.invited(t, bootOne) + e.invited(t, bootTwo); got != 1 {
				t.Fatalf("%d invited; want the other one", got)
			}
			e.mustRun(t)
			if one, two := e.invited(t, bootOne), e.invited(t, bootTwo); one != 1 || two != 1 {
				t.Errorf("invited %d and %d times; want each once", one, two)
			}
		})
	}
}

// TestBootstrapKeyAgedOut: with the idempotency key gone, a pending invitation is still not sent
// again; one that expired is, at the next start.
func TestBootstrapKeyAgedOut(t *testing.T) {
	t.Parallel()
	e := newBootEnv(t, bootOne)
	e.mustRun(t)
	e.exec(t, "UPDATE idempotency_keys SET created_at = created_at - interval '25 hours'")
	e.mustRun(t)
	if n := e.invited(t, bootOne); n != 1 {
		t.Errorf("invited %d times; want 1", n)
	}
	id := e.accountOf(t, bootOne)
	e.exec(t, "UPDATE accounts SET status = 'deleted' WHERE id = ?", id)
	e.exec(t, "UPDATE identifiers SET retired_at = now() WHERE account_id = ?", id)
	e.age(t)
	e.mustRun(t)
	if n := e.invited(t, bootOne); n != 2 {
		t.Errorf("invited %d times after the first expired; want 2", n)
	}
}

// TestBootstrapExpiredInvitation: an invitation past its expiry that the flow-expiry job has not
// processed yet is not an open one: the run fails, so that the scheduler tries it again, and invites
// anew once expiry has released the email (SDD D-11). A success would end the job for good.
func TestBootstrapExpiredInvitation(t *testing.T) {
	t.Parallel()
	e := newBootEnv(t, bootOne)
	e.mustRun(t)
	id := e.accountOf(t, bootOne)
	e.exec(t, "UPDATE flows SET expires_at = now() - interval '1 second' WHERE account_id = ?", id)
	e.exec(t, "UPDATE idempotency_keys SET created_at = created_at - interval '25 hours'")
	e.age(t)
	if err := e.run(t); !errors.Is(err, app.ErrInvitationExpired) {
		t.Fatalf("Run = %v; want ErrInvitationExpired", err)
	}
	expiry, err := app.NewFlowExpiry(app.FlowExpiryDeps{UnitOfWork: e.uow, Accounts: e.repo, Flows: e.flows, Expiring: e.flows,
		Outbox: e.regDeps.Outbox, Audit: e.regDeps.Audit, Metrics: e.metrics, Logger: e.regDeps.Logger}, app.DefaultExpiryBatch)
	if err != nil {
		t.Fatal(err)
	}
	if err := expiry.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.mustRun(t)
	if n := e.invited(t, bootOne); n != 2 {
		t.Errorf("invited %d times; want a second invitation after the first expired", n)
	}
}

// flakyHolder fails the first check for a role's holder.
type flakyHolder struct {
	app.BootstrapStore
	failed bool
}

func (s *flakyHolder) RoleHeld(ctx context.Context, roles []string) (bool, error) {
	if !s.failed {
		s.failed = true
		return false, errors.New("the store went away")
	}
	return s.BootstrapStore.RoleHeld(ctx, roles)
}

// TestBootstrapHolderCheckFails: a failed holder check fails the run and invites nobody; a success
// would end the job with no administrator.
func TestBootstrapHolderCheckFails(t *testing.T) {
	t.Parallel()
	e := newBootEnv(t, bootOne)
	e.bdeps.Store = &flakyHolder{BootstrapStore: e.bdeps.Store}
	if err := e.run(t); err == nil || e.invited(t, bootOne) != 0 {
		t.Fatalf("Run = %v; want a failure and nobody invited", err)
	}
	e.mustRun(t)
	if n := e.invited(t, bootOne); n != 1 {
		t.Errorf("invited %d times; want 1", n)
	}
}

// TestBootstrapKeyHeld: an email whose account closed while its key is kept has no invitation, by a
// replay or a reused key alike: the run fails, so the scheduler tries again, and invites once the
// key has aged out.
func TestBootstrapKeyHeld(t *testing.T) {
	t.Parallel()
	for name, roles := range map[string][]string{"replay": {"admin"}, "reused key": {"admin", "auditor"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newBootEnv(t, bootOne)
			e.mustRun(t)
			id := e.accountOf(t, bootOne)
			e.exec(t, "UPDATE accounts SET status = 'deleted' WHERE id = ?", id)
			e.exec(t, "UPDATE identifiers SET retired_at = now() WHERE account_id = ?", id)
			e.age(t)
			e.bopts.Roles = roles
			before := tables(t, e.su)
			if err := e.run(t); !errors.Is(err, app.ErrInvitationKeyHeld) || !strings.Contains(err.Error(), "line 1") {
				t.Fatalf("Run = %v; want ErrInvitationKeyHeld on line 1", err)
			}
			if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
				t.Errorf("tables changed:\n%s", diff)
			}
			e.exec(t, "UPDATE idempotency_keys SET created_at = created_at - interval '25 hours'")
			e.mustRun(t)
			if n := e.invited(t, bootOne); n != 2 {
				t.Errorf("invited %d times; want a second invitation", n)
			}
		})
	}
}

// meetingStore lets nobody past its first two Invited until both leaders have found the email uninvited.
type meetingStore struct {
	app.BootstrapStore
	ready *sync.WaitGroup
	calls *atomic.Int32
}

func (s meetingStore) Invited(ctx context.Context, idType, value string, roles []string) (bool, error) {
	got, err := s.BootstrapStore.Invited(ctx, idType, value, roles)
	if s.calls.Add(1) <= 2 {
		s.ready.Done()
		s.ready.Wait()
	}
	return got, err
}

// TestBootstrapTwoLeaders: two leaders that overlap and both find the email uninvited send one
// invitation: the idempotency key settles it.
func TestBootstrapTwoLeaders(t *testing.T) {
	t.Parallel()
	e := newBootEnv(t, bootOne)
	var ready, wg sync.WaitGroup
	ready.Add(2)
	e.bdeps.Store = meetingStore{e.bdeps.Store, &ready, new(atomic.Int32)}
	e.bdeps.Invitations = e.inv
	b, err := app.NewBootstrap(e.bdeps, e.bopts)
	if err != nil {
		t.Fatal(err)
	}
	var errs [2]error
	for i := range errs {
		wg.Go(func() { errs[i] = b.Run(context.Background()) })
	}
	wg.Wait()
	if errs[0] != nil || errs[1] != nil {
		t.Errorf("runs = %v; want both to succeed", errs)
	}
	if n := e.invited(t, bootOne); n != 1 {
		t.Errorf("invited %d times; want 1", n)
	}
}

// TestBootstrapSendRefused: an invitation the send limits refuse fails the run, so that it is
// tried again, and stores no answer under its key.
func TestBootstrapSendRefused(t *testing.T) {
	t.Parallel()
	e := newBootEnv(t, bootOne, bootTwo)
	e.invite(t, "web", bootOne) // a member's invitation: it holds no bootstrap role, but uses the window
	err := e.run(t)
	if !hasDomainCode(err, domain.CodeResendTooSoon) {
		t.Fatalf("Run = %v; want the send refusal", err)
	}
	if n := e.invited(t, bootTwo); n != 1 {
		t.Errorf("the other email was invited %d times; want 1", n)
	}
	e.age(t)
	e.mustRun(t)
	if n := e.invited(t, bootOne); n != 2 {
		t.Errorf("%d invitations; want the member's and the bootstrap's", n)
	}
}

// TestBootstrapSkips: an email another account holds verified is logged by its line and skipped;
// the run succeeds, since a retry changes nothing.
func TestBootstrapSkips(t *testing.T) {
	t.Parallel()
	e := newBootEnv(t, bootTwo, bootOne)
	e.registeredElsewhere(t, "email", bootTwo)
	e.mustRun(t)
	if one, two := e.invited(t, bootOne), e.invited(t, bootTwo); one != 1 || two != 0 {
		t.Errorf("invited %d and %d times; want only the free address", one, two)
	}
	if want := "line=1 code=IDENTIFIER_TAKEN"; !strings.Contains(e.logs.String(), want) {
		t.Errorf("the log has no %q", want)
	}
	e.checkNoPersonal(t, bootOne, bootTwo)
}

// TestNewBootstrapRefuses: every dependency and option is required.
func TestNewBootstrapRefuses(t *testing.T) {
	t.Parallel()
	e := newBootEnv(t, bootOne)
	e.bdeps.Invitations = e.inv
	for name, edit := range map[string]func(*app.BootstrapDeps, *app.BootstrapOptions){
		"Invitations":              func(d *app.BootstrapDeps, _ *app.BootstrapOptions) { d.Invitations = nil },
		"Store":                    func(d *app.BootstrapDeps, _ *app.BootstrapOptions) { d.Store = nil },
		"Index":                    func(d *app.BootstrapDeps, _ *app.BootstrapOptions) { d.Index = nil },
		"RequestHash":              func(d *app.BootstrapDeps, _ *app.BootstrapOptions) { d.RequestHash = nil },
		"Logger":                   func(d *app.BootstrapDeps, _ *app.BootstrapOptions) { d.Logger = nil },
		"Emails":                   func(_ *app.BootstrapDeps, o *app.BootstrapOptions) { o.Emails = nil },
		"Roles":                    func(_ *app.BootstrapDeps, o *app.BootstrapOptions) { o.Roles = nil },
		"ClientID":                 func(_ *app.BootstrapDeps, o *app.BootstrapOptions) { o.ClientID = "" },
		"with links":               func(_ *app.BootstrapDeps, o *app.BootstrapOptions) { o.ClientID = "nolink" },
		"catalogue":                func(_ *app.BootstrapDeps, o *app.BootstrapOptions) { o.Roles = []string{"root"} },
		"does not allow":           func(_ *app.BootstrapDeps, o *app.BootstrapOptions) { o.Roles = []string{"admin", "member"} },
		"line 1 is not normalised": func(_ *app.BootstrapDeps, o *app.BootstrapOptions) { o.Emails = bootEmails("Ada@Example.org") },
	} {
		d, o := e.bdeps, e.bopts
		edit(&d, &o)
		if _, err := app.NewBootstrap(d, o); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("without %s: %v; want an error naming it", name, err)
		}
	}
}

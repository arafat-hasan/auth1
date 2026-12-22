package app_test

import (
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

func (e *controlEnv) setRoles(t *testing.T, key string, id uuid.UUID, roles ...string) result {
	t.Helper()
	var r result
	var err error
	cmd := app.SetRoles{AccountID: id, Roles: append([]string{}, roles...)} // never nil, which is refused
	if r.resp, err = e.ctl.SetRoles(t.Context(), write(key, "x"), cmd, r.record); err != nil {
		t.Fatalf("SetRoles: %v", err)
	}
	return r
}

// grants returns the account's roles with who granted each.
func (e *controlEnv) grants(t *testing.T, id uuid.UUID) map[string]string {
	t.Helper()
	roles, err := e.repo.Roles(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range roles {
		out[r.Name] = r.GrantedBy
	}
	return out
}

// TestSetRoles: the set is replaced, new roles are granted by the calling service and kept ones
// keep their grant; the event lists what changed; the same set is a no-op, and an empty one
// removes every role.
func TestSetRoles(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	id := e.user.ID // holds member, granted by system
	r := e.setRoles(t, "1", id, "member", "auditor", "admin")
	if r.err != nil || !cmp.Equal(r.rec.Roles, []string{"admin", "auditor", "member"}) || r.rec.Version != e.version(t, id) {
		t.Fatalf("answer %v (roles %v), %v", r.rec, r.rec.Roles, r.err)
	}
	by := "service:" + ctlCaller
	if diff := cmp.Diff(map[string]string{"member": "system", "auditor": by, "admin": by}, e.grants(t, id)); diff != "" {
		t.Errorf("grants (-want +got):\n%s", diff)
	}
	before := e.version(t, id)
	if r = e.setRoles(t, "2", id, "auditor", "member", "admin"); r.err != nil || r.rec.Version != before+1 || e.version(t, id) != before+1 {
		t.Errorf("no-op: %v, %v; want the record at version %d", r.rec, r.err, before+1)
	}
	if r = e.setRoles(t, "3", id); r.err != nil || len(r.rec.Roles) != 0 || len(e.grants(t, id)) != 0 {
		t.Errorf("empty set: %v, %v", r.rec.Roles, r.err)
	}

	all, none := []any{"admin", "auditor", "member"}, []any{}
	want := []map[string]any{
		{"account_id": id.String(), "roles": all, "previous_roles": []any{"member"}, "added": []any{"admin", "auditor"},
			"removed": none, "actor": ctlActor},
		{"account_id": id.String(), "roles": none, "previous_roles": all, "added": none, "removed": all, "actor": ctlActor},
	}
	var got []map[string]any
	for _, ev := range e.events(t, id, app.EventRolesChanged) {
		got = append(got, ev.Data)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("events (-want +got):\n%s", diff)
	}
	wantAudits := []map[string]any{
		{"outcome": "success", "changed": true, "added": []any{"admin", "auditor"}, "removed": none, "sessions_revoked": float64(0)},
		{"outcome": "success", "changed": false, "added": none, "removed": none, "sessions_revoked": float64(0)},
		{"outcome": "success", "changed": true, "added": none, "removed": all, "sessions_revoked": float64(0)},
	}
	if diff := cmp.Diff(wantAudits, e.audits(t, "account.set_roles")); diff != "" {
		t.Errorf("audits (-want +got):\n%s", diff)
	}
}

// TestSetRolesRevokesOnRemoval: removing a role revokes every session with
// roles.revoke_sessions_on_removal on, and none with it off; adding one never does (SDD D-6).
func TestSetRolesRevokesOnRemoval(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	id := e.user.ID
	a, b := e.login(t, "web"), e.login(t, "native")
	e.setRoles(t, "add", id, "member", "auditor")
	if e.revokeReason(t, a) != "" {
		t.Fatal("adding a role revoked a session")
	}
	r := e.setRoles(t, "remove", id, "member")
	if e.revokeReason(t, a) != "roles_removed" || e.revokeReason(t, b) != "roles_removed" {
		t.Errorf("sessions %q and %q, want both roles_removed", e.revokeReason(t, a), e.revokeReason(t, b))
	}
	want := []string{app.EventRolesChanged, app.EventRolesChanged, app.EventSessionsRevoked}
	if diff := cmp.Diff(want, e.allEvents(t, id)); diff != "" {
		t.Errorf("events (-want +got):\n%s", diff)
	}
	ev := e.events(t, id, app.EventSessionsRevoked)
	if len(ev) != 1 || ev[0].Data["reason"] != "roles_removed" || ev[0].Data["count"] != float64(2) || ev[0].Version != r.rec.Version {
		t.Errorf("sessions event %v, answer at version %d", ev, r.rec.Version)
	}
	if a := e.audits(t, "account.set_roles"); len(a) != 2 || a[0]["sessions_revoked"] != float64(0) || a[1]["sessions_revoked"] != float64(2) {
		t.Errorf("audits %v, want 0 then 2 sessions revoked", a)
	}
	if n := e.notices(t, "notice_sessions_revoked"); len(n) != 0 {
		t.Errorf("notices %v for a role change, want none", n)
	}

	e.opts.RevokeOnRoleRemoval = false
	e.build(t)
	e.setRoles(t, "add again", id, "member", "auditor")
	c := e.login(t, "web")
	e.setRoles(t, "remove again", id, "member")
	if got := e.revokeReason(t, c); got != "" {
		t.Errorf("with the option off, removing a role revoked the session (%s)", got)
	}
}

// TestSetRolesSet: a repeated role counts once, and no list at all is refused, never read as the
// empty set, which removes every role.
func TestSetRolesSet(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	id := e.user.ID // holds member
	if r := e.setRoles(t, "repeat", id, "auditor", "member", "auditor"); r.err != nil {
		t.Fatal(r.err)
	}
	ev := e.events(t, id, app.EventRolesChanged)
	if len(ev) != 1 || !cmp.Equal(ev[0].Data["roles"], []any{"auditor", "member"}) || !cmp.Equal(ev[0].Data["added"], []any{"auditor"}) {
		t.Errorf("events %v, want auditor once", ev)
	}
	var r result
	if _, err := e.ctl.SetRoles(t.Context(), write("nil", "x"), app.SetRoles{AccountID: id}, r.record); err != nil {
		t.Fatal(err)
	}
	if codeOf(r.err) != domain.CodeValidationFailed || len(e.grants(t, id)) != 2 {
		t.Errorf("nil roles: %v, grants %v; want VALIDATION_FAILED and both kept", r.err, e.grants(t, id))
	}
}

// TestSetRolesRefused: a role outside the catalogue, and an account that is pending or deleted,
// change nothing.
func TestSetRolesRefused(t *testing.T) {
	t.Parallel()
	e := newControlEnv(t)
	for i, tc := range []struct {
		status account.Status
		roles  []string
		want   domain.Code
	}{
		{account.StatusActive, []string{"member", "root"}, domain.CodeRoleUnknown},
		{account.StatusPending, []string{"admin"}, domain.CodeStatusTransitionInvalid},
		{account.StatusDeleted, []string{"admin"}, domain.CodeStatusTransitionInvalid},
	} {
		id := e.newAccount(t, fmt.Sprintf("r%d@example.org", i), false)
		e.put(t, id, tc.status)
		before := e.version(t, id)
		r := e.setRoles(t, fmt.Sprint(i), id, tc.roles...)
		if codeOf(r.err) != tc.want {
			t.Errorf("%s with %v: %v, want %s", tc.status, tc.roles, r.err, tc.want)
		}
		if g := e.grants(t, id); len(g) != 1 || g["member"] != "system" || e.version(t, id) != before || len(e.allEvents(t, id)) != 0 {
			t.Errorf("%s: grants %v, version %d; want nothing changed", tc.status, g, e.version(t, id))
		}
	}
	if r := e.setRoles(t, "gone", uuid.New(), "member"); codeOf(r.err) != domain.CodeNotFound {
		t.Errorf("unknown account: %v", r.err)
	}
	for _, s := range []account.Status{account.StatusSuspended, account.StatusBanned} {
		id := e.newAccount(t, string(s)+"@example.org", false)
		e.put(t, id, s)
		if r := e.setRoles(t, string(s), id, "admin"); r.err != nil {
			t.Errorf("%s: %v, want the roles changed", s, r.err)
		}
	}
}

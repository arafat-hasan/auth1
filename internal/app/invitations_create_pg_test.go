package app_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

func asDomain(err error, de **domain.Error) bool { return errors.As(err, de) }

// near reports whether d is want, give or take the test's own time.
func near(d, want time.Duration) bool { return d > want-time.Minute && d < want+time.Minute }

// TestInvite: an invitation creates a pending account without a password, its roles granted by the
// caller, and an invitation flow and link for 72 h, sent with references only; it emits no event
// (TDD-02 §8, TDD-05 §6).
func TestInvite(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, true)
	cmd := inviteCmd("web", "  Grace.Hopper@Example.org ")
	cmd.Roles, cmd.Locale = []string{"member", "auditor"}, "de"
	r, err := e.create(t, write("k1", "a"), cmd)
	if err != nil || r.err != nil {
		t.Fatalf("Create = %v, %v", err, r.err)
	}
	want := app.DirectoryRecord{ID: r.rec.ID, DisplayName: inviteName, Status: account.StatusPending,
		Roles: []string{"auditor", "member"}, Locale: "de", CreatedAt: r.rec.CreatedAt, Version: r.rec.Version}
	if diff := cmp.Diff(want, r.rec); diff != "" {
		t.Errorf("record (-want +got):\n%s", diff)
	}
	a, err := e.repo.Get(t.Context(), r.rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a.RegisteredVia != "invitation" || a.Version != r.rec.Version {
		t.Errorf("account via %q at version %d; want invitation at the record's %d", a.RegisteredVia, a.Version, r.rec.Version)
	}
	_, err = e.repo.PasswordCredential(t.Context(), a.ID)
	checkDomainCode(t, "password", err, domain.CodeNotFound)
	roles, err := e.repo.Roles(t.Context(), a.ID)
	if err != nil || len(roles) != 2 {
		t.Fatalf("roles = %v, %v", roles, err)
	}
	for _, role := range roles {
		if role.GrantedBy != "service:"+ctlCaller {
			t.Errorf("role %s granted by %q; want service:%s", role.Name, role.GrantedBy, ctlCaller)
		}
	}
	ids, err := e.repo.Identifiers(t.Context(), a.ID)
	if err != nil || len(ids) != 1 || ids[0].Value != inviteEmail || ids[0].VerifiedAt != nil {
		t.Errorf("identifiers = %d, %v; want the normalised email, unverified", len(ids), err)
	}
	f := e.flowOf(t, a.ID)
	if diff := cmp.Diff(flow.InvitationState{Roles: []string{"auditor", "member"}, PendingTypes: []string{"email", "phone"}}, f.State); diff != "" {
		t.Errorf("state (-want +got):\n%s", diff)
	}
	ch := e.challenge(t, a.ID, "invitation", "email")
	if f.ClientID != "web" || !near(f.TTL, inviteTTL) || !near(ch.TTL, inviteTTL) || !ch.Open || ch.Sends != 1 {
		t.Errorf("flow on %s for %v, challenge %+v; want web, 72h, open and sent once", f.ClientID, f.TTL, ch)
	}
	sent := e.deliveryBodies(t, "auth.invitation_link")
	if len(sent) != 1 {
		t.Fatalf("sent %d invitations; want 1", len(sent))
	}
	if diff := cmp.Diff(map[string]any{"link": "auth1:link:" + ch.ID.String(), "display_name": "auth1:display-name:" + a.ID.String()},
		sent[0]["variables"]); diff != "" {
		t.Errorf("variables (-want +got):\n%s", diff)
	}
	if sent[0]["locale"] != "de" {
		t.Errorf("locale = %v; want de", sent[0]["locale"])
	}
	if n := e.count(t, "SELECT count(*) FROM outbox WHERE destination = 'event' AND subject = ?", a.ID); n != 0 {
		t.Errorf("%d events; want none", n)
	}
	got := e.audits(t, "invitation.create")
	if len(got) != 1 || got[0]["outcome"] != "success" || got[0]["flow_id"] != f.ID.String() {
		t.Errorf("audit = %v; want one success with the flow", got)
	}
	e.checkNoPersonal(t, string(ch.Secret))
}

// TestInviteDefaultLocale: without a locale an invitation takes locales.default.
func TestInviteDefaultLocale(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	a, err := e.repo.Get(t.Context(), e.invite(t, "web", inviteEmail))
	if err != nil || a.Locale != "en-GB" {
		t.Errorf("locale = %q, %v; want en-GB", a.Locale, err)
	}
}

// TestInviteRefuses: each refusal writes nothing but its stored answer and its audit, which holds
// the code only.
func TestInviteRefuses(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	e.registeredElsewhere(t, "email", "taken@example.org")
	for name, tc := range map[string]struct {
		edit func(*app.CreateInvitation)
		want string
	}{
		"unknown client":      {func(c *app.CreateInvitation) { c.ClientID = "nope" }, "VALIDATION_FAILED client_id: unknown"},
		"client without link": {func(c *app.CreateInvitation) { c.ClientID = "nolink" }, "VALIDATION_FAILED client_id: not_allowed"},
		"unknown role":        {func(c *app.CreateInvitation) { c.Roles = []string{"member", "root"} }, "ROLE_UNKNOWN"},
		"no role allowed":     {func(c *app.CreateInvitation) { c.Roles = []string{"auditor", "admin"} }, "VALIDATION_FAILED roles: not_allowed"},
		"no role":             {func(c *app.CreateInvitation) { c.Roles = nil }, "VALIDATION_FAILED roles: required"},
		"unknown locale":      {func(c *app.CreateInvitation) { c.Locale = "xx" }, "VALIDATION_FAILED locale: unknown"},
		"bad email":           {func(c *app.CreateInvitation) { c.Email = "not an address" }, "IDENTIFIER_NOT_ALLOWED"},
		"taken":               {func(c *app.CreateInvitation) { c.Email = "taken@example.org" }, "IDENTIFIER_TAKEN"},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := inviteCmd("web", inviteEmail)
			tc.edit(&cmd)
			before, audits := tables(t, e.su), len(e.audits(t, "invitation.create"))
			r, err := e.create(t, write("k-"+name, name), cmd)
			if err != nil {
				t.Fatal(err)
			}
			if got := field(r.err); got != tc.want {
				t.Errorf("refusal = %s; want %s", got, tc.want)
			}
			after := tables(t, e.su)
			delete(before, "idempotency_keys")
			delete(after, "idempotency_keys")
			if diff := cmp.Diff(before, after); diff != "" {
				t.Errorf("tables changed:\n%s", diff)
			}
			got := e.audits(t, "invitation.create")
			want := map[string]any{"outcome": "failure", "code": strings.Fields(tc.want)[0]}
			if len(got) != audits+1 || cmp.Diff(want, got[len(got)-1]) != "" {
				t.Errorf("audit = %v; want one more, %v", got, want)
			}
		})
	}
	e.checkNoPersonal(t, "taken@example.org")
}

// TestInviteUnverifiedElsewhere: an unverified holder of the email, another pending invitation,
// does not block an invitation (I-1 is on verified values).
func TestInviteUnverifiedElsewhere(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	first := e.invite(t, "web", inviteEmail)
	e.age(t)
	if second := e.invite(t, "web", inviteEmail); second == first {
		t.Error("the second invitation returned the first account")
	}
}

// TestInviteSendRefused: an invitation whose message the per-address limits refuse is refused
// whole, and its key stays free, so the same request succeeds later: nothing could send an
// unaccepted invitation again (P-5).
func TestInviteSendRefused(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		block func(t *testing.T, e *inviteEnv, id uuid.UUID)
		want  domain.Code
	}{
		"short window": {func(*testing.T, *inviteEnv, uuid.UUID) {}, domain.CodeResendTooSoon},
		"long window": {func(t *testing.T, e *inviteEnv, _ uuid.UUID) {
			e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '10 minutes'")
			e.exec(t, `INSERT INTO challenge_sends SELECT challenge_id, n, target_bidx, sent_at
				FROM challenge_sends, generate_series(2, 5) n`)
		}, domain.CodeRateLimited},
		"cooldown": {func(t *testing.T, e *inviteEnv, id uuid.UUID) {
			e.age(t)
			e.exec(t, `UPDATE challenges SET closed_at = now(), attempts = max_attempts, secret = NULL
				WHERE flow_id = (SELECT id FROM flows WHERE account_id = ?)`, id)
		}, domain.CodeResendTooSoon},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newInviteEnv(t, false)
			tc.block(t, e, e.invite(t, "web", inviteEmail))
			before := tables(t, e.su)
			w, cmd := write("again", "again"), inviteCmd("web", inviteEmail)
			_, err := e.create(t, w, cmd)
			var de *domain.Error
			if !errors.As(err, &de) || de.Code != tc.want || de.RetryAfter <= 0 {
				t.Fatalf("Create = %v; want %s with a retry time", err, tc.want)
			}
			if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
				t.Errorf("tables changed:\n%s", diff)
			}
			e.age(t)
			e.exec(t, "UPDATE challenges SET closed_at = closed_at - interval '1 hour' WHERE closed_at IS NOT NULL")
			if r, err := e.create(t, w, cmd); err != nil || r.err != nil {
				t.Errorf("the same request later = %v, %v; want it invited", err, r.err)
			}
		})
	}
}

// TestInviteReplay: a retried request sends nothing more and answers the same; a different one
// under the key is refused.
func TestInviteReplay(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	first, err := e.create(t, write("k", "a"), inviteCmd("web", inviteEmail))
	if err != nil {
		t.Fatal(err)
	}
	before := tables(t, e.su)
	again, err := e.create(t, write("k", "a"), inviteCmd("web", inviteEmail))
	if err != nil || string(again.resp.Body) != string(first.resp.Body) {
		t.Errorf("replay = %v, %v; want the first answer", again.resp, err)
	}
	_, err = e.create(t, write("k", "b"), inviteCmd("web", "other@example.org"))
	checkDomainCode(t, "reused key", err, domain.CodeIdempotencyKeyReused)
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("tables changed:\n%s", diff)
	}
}

// TestCreateInvitationString: the command prints without the email and the display name.
func TestCreateInvitationString(t *testing.T) {
	t.Parallel()
	c := inviteCmd("web", inviteEmail)
	for _, s := range []string{c.String(), fmt.Sprintf("%v %+v %#v %s", c, c, c, c), c.LogValue().String()} {
		if strings.Contains(s, inviteEmail) || strings.Contains(s, inviteName) || !strings.Contains(s, "web") {
			t.Errorf("%q: want the client without personal values", s)
		}
	}
}

// TestNewInvitationsRefuses: every dependency is required, a client must be a registration client,
// and the default locale must be allowed.
func TestNewInvitationsRefuses(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	for name, edit := range map[string]func(*app.InvitationDeps, *app.InvitationOptions){
		"Idempotency":    func(d *app.InvitationDeps, _ *app.InvitationOptions) { d.Idempotency = nil },
		"Registration":   func(d *app.InvitationDeps, _ *app.InvitationOptions) { d.Registration = nil },
		"Challenges":     func(d *app.InvitationDeps, _ *app.InvitationOptions) { d.Challenges = nil },
		"Records":        func(d *app.InvitationDeps, _ *app.InvitationOptions) { d.Records = nil },
		"flow lifetime":  func(_ *app.InvitationDeps, o *app.InvitationOptions) { o.FlowTTL = 0 },
		"link lifetime":  func(_ *app.InvitationDeps, o *app.InvitationOptions) { o.FlowTTL = time.Hour },
		"default locale": func(_ *app.InvitationDeps, o *app.InvitationOptions) { o.DefaultLocale = "xx" },
		"client \"other\"": func(_ *app.InvitationDeps, o *app.InvitationOptions) {
			o.Clients = map[string]app.InvitationClient{"other": {}}
		},
	} {
		d, o := e.ideps, e.iopts
		edit(&d, &o)
		if _, err := app.NewInvitations(d, o); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("without %s: %v; want an error naming it", name, err)
		}
	}
}

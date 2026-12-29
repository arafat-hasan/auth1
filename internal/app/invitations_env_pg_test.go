package app_test

// Invitations on PostgreSQL (TDD-02 §8): the real repositories, app.Idempotency and the
// registration steps an accepted invitation continues on. The deployment verifies email by link
// and phone (+44) by SMS; invitations live 72 h, verification links 24 h.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

const (
	inviteTTL   = 72 * time.Hour
	inviteEmail = "grace.hopper@example.org"
	inviteName  = "Grace Hopper"
	invitePhone = "+447400123456"
)

type inviteEnv struct {
	*completeEnv
	records *postgres.Directory
	ideps   app.InvitationDeps
	iopts   app.InvitationOptions
	inv     *app.Invitations
}

// newInviteEnv builds the environment; phone says whether the policy requires a phone.
func newInviteEnv(t *testing.T, phone bool) *inviteEnv {
	t.Helper()
	e := &inviteEnv{completeEnv: newCompleteEnv(t)}
	registry, err := identifier.NewRegistry(identifier.Builtin(), map[string]identifier.Policy{
		"email": {Required: true, Verify: flow.MethodEmailLink, SignIn: true},
		"phone": {Required: phone, Verify: flow.MethodSMSOTP, CallingCodes: []string{"44"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.regDeps.Registry = registry
	e.regOpts.Clients["admin"] = app.RegistrationClient{ID: "admin"}
	e.regOpts.Clients["nolink"] = app.RegistrationClient{ID: "nolink"}
	e.regOpts.Locales = []string{"en-GB", "de"}
	e.records = postgres.NewDirectory(e.db, e.fc, e.bidx)
	types, errs := message.NewTypes(nil)
	if errs != nil {
		t.Fatal(errs)
	}
	ids, rules := system.UUIDv7{}, challengeRules
	rules.LinkTTL = inviteTTL
	links, err := app.NewChallenges(e.flows, e.regDeps.Outbox, app.NewMessages(types), e.mac, ids, e.clock, e.sms, e.metrics, rand.Reader, rules)
	if err != nil {
		t.Fatal(err)
	}
	idem, err := app.NewIdempotency(e.uow, e.uow, postgres.NewIdempotencyKeys(e.db, e.fc), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	e.ideps = app.InvitationDeps{Idempotency: idem, Challenges: links, Records: e.records}
	e.iopts = app.InvitationOptions{
		Clients: map[string]app.InvitationClient{
			"web":    {AllowedRoles: []string{"member"}, Links: true},
			"secure": {AllowedRoles: []string{"member"}, Links: true},
			"admin":  {AllowedRoles: []string{"admin", "auditor"}, Links: true},
			"nolink": {AllowedRoles: []string{"member"}},
		},
		DefaultLocale: "en-GB", Roles: []string{"member", "auditor", "admin"}, FlowTTL: inviteTTL,
	}
	e.build(t)
	return e
}

// build rebuilds the registration and the invitations from the environment's dependencies.
func (e *inviteEnv) build(t *testing.T) {
	t.Helper()
	var err error
	if e.reg, err = app.NewRegistration(e.regDeps, e.regOpts); err != nil {
		t.Fatal(err)
	}
	e.ideps.Registration = e.reg
	if e.inv, err = app.NewInvitations(e.ideps, e.iopts); err != nil {
		t.Fatal(err)
	}
}

// inviteCmd invites email to client with the role member.
func inviteCmd(client, email string) app.CreateInvitation {
	return app.CreateInvitation{Email: email, DisplayName: inviteName, ClientID: client, Roles: []string{"member"}}
}

// create creates the invitation and returns what it rendered, and Create's error. A 429 is
// rendered as one, as the handlers do.
func (e *inviteEnv) create(t *testing.T, w app.ServiceWrite, cmd app.CreateInvitation) (result, error) {
	t.Helper()
	var r result
	resp, err := e.inv.Create(t.Context(), w, cmd, func(rec app.DirectoryRecord, err error) (app.IdempotentResponse, error) {
		if hasDomainCode(err, domain.CodeResendTooSoon) || hasDomainCode(err, domain.CodeRateLimited) {
			return app.IdempotentResponse{Status: 429}, nil
		}
		return r.record(rec, err)
	})
	r.resp = resp
	return r, err
}

// invite invites email to client and returns the new account's id.
func (e *inviteEnv) invite(t *testing.T, client, email string) uuid.UUID {
	t.Helper()
	r, err := e.create(t, write("key-"+uuid.NewString(), email), inviteCmd(client, email))
	if err != nil || r.err != nil {
		t.Fatalf("invite: %v, %v", err, r.err)
	}
	return r.rec.ID
}

// challengeRow is a challenge as stored, with its secret opened when it has one.
type challengeRow struct {
	ID       uuid.UUID
	Open     bool
	Consumed bool
	Sends    int
	TTL      time.Duration
	Secret   flow.Secret
}

// challenge returns the account's newest challenge of purpose on its identifier of type idType.
func (e *inviteEnv) challenge(t *testing.T, accountID uuid.UUID, purpose, idType string) challengeRow {
	t.Helper()
	var (
		r       challengeRow
		sealed  []byte
		expires time.Time
	)
	if err := e.su.QueryRowContext(t.Context(), `
		SELECT c.id, c.closed_at IS NULL, c.consumed_at IS NOT NULL, c.sends, c.secret, c.expires_at
		FROM challenges c JOIN flows f ON f.id = c.flow_id JOIN identifiers i ON i.id = c.identifier_id
		WHERE f.account_id = ? AND c.purpose = ? AND i.type = ? ORDER BY c.created_at DESC, c.id DESC LIMIT 1`,
		accountID, purpose, idType).Scan(&r.ID, &r.Open, &r.Consumed, &r.Sends, &sealed, &expires); err != nil {
		t.Fatalf("%s challenge on %s: %v", purpose, idType, err)
	}
	r.TTL = expires.Sub(e.clock.Now())
	if len(sealed) > 0 {
		plain, err := e.fc.Open(app.NewPlace("challenges", "secret", r.ID), sealed)
		if err != nil {
			t.Fatal(err)
		}
		r.Secret = flow.Secret(plain)
	}
	return r
}

// token is the account's invitation link token.
func (e *inviteEnv) token(t *testing.T, accountID uuid.UUID) flow.Secret {
	t.Helper()
	return e.challenge(t, accountID, "invitation", "email").Secret
}

// flowRow is the account's invitation flow as stored.
type flowRow struct {
	ID       uuid.UUID
	ClientID string
	State    flow.InvitationState
	TTL      time.Duration
}

func (e *inviteEnv) flowOf(t *testing.T, accountID uuid.UUID) flowRow {
	t.Helper()
	var (
		r       flowRow
		state   []byte
		expires time.Time
	)
	if err := e.su.QueryRowContext(t.Context(),
		"SELECT id, client_id, state, expires_at FROM flows WHERE account_id = ? AND kind = 'invitation'", accountID).
		Scan(&r.ID, &r.ClientID, &state, &expires); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(state, &r.State); err != nil {
		t.Fatal(err)
	}
	r.TTL = expires.Sub(e.clock.Now())
	return r
}

// age moves every send two hours back, so the send limits leave room for what comes next.
func (e *inviteEnv) age(t *testing.T) {
	t.Helper()
	e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '2 hours'")
	e.exec(t, "UPDATE challenges SET last_sent_at = last_sent_at - interval '2 hours' WHERE last_sent_at IS NOT NULL")
}

// resume resumes the account's flow by an emailed link and returns the answer.
func (e *inviteEnv) resume(t *testing.T, accountID uuid.UUID, email string) app.LinkConfirmed {
	t.Helper()
	e.age(t)
	if err := e.reg.RequestResume(t.Context(), app.RequestResume{ClientID: "web", IdentifierType: "email", Value: email, IP: mfaIP}); err != nil {
		t.Fatal(err)
	}
	c, err := e.reg.ConfirmLink(t.Context(), app.ConfirmLink{Token: e.challenge(t, accountID, "resume", "email").Secret, IP: mfaIP})
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	return c
}

// count returns the one integer of query.
func (e *inviteEnv) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := e.su.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// deliveryBodies returns the delivery requests of type typ, oldest first.
func (e *inviteEnv) deliveryBodies(t *testing.T, typ string) []map[string]any {
	t.Helper()
	var raw []byte
	if err := e.su.QueryRowContext(t.Context(), `SELECT coalesce(json_agg(body ORDER BY created_at, id), '[]')
		FROM outbox WHERE destination = 'delivery' AND type = ?`, typ).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// registeredElsewhere stores an active account holding value verified as idType.
func (e *inviteEnv) registeredElsewhere(t *testing.T, idType, value string) uuid.UUID {
	t.Helper()
	ids := system.UUIDv7{}
	id := ids.New()
	e.do(t, func(ctx context.Context) error {
		return e.repo.Create(ctx, account.NewAccount{ID: id, DisplayName: "Other", Locale: "en-GB", RegisteredVia: "web",
			Identifiers: []account.NewIdentifier{{ID: ids.New(), Type: idType, Value: value, Verified: true}},
			Password:    &account.PasswordCredential{Hash: "phc:x", PepperKID: "1"}, Roles: []string{"member"}})
	})
	e.exec(t, "UPDATE accounts SET status = 'active' WHERE id = ?", id)
	return id
}

// checkNoPersonal fails when a value is in the outbox bodies, the audit or the log (G-6). The
// invitee's values and the given secrets are checked, in any case.
func (e *inviteEnv) checkNoPersonal(t *testing.T, values ...string) {
	t.Helper()
	var stored string
	if err := e.su.QueryRowContext(t.Context(), `SELECT
		coalesce((SELECT string_agg(body::text, ' ') FROM outbox), '') || ' ' ||
		coalesce((SELECT string_agg(a::text, ' ') FROM auth_audit a), '')`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	all := strings.ToLower(stored + " " + e.logs.String())
	for _, v := range append(slices.Clone(values), inviteEmail, "grace.hopper", inviteName, invitePhone, "7400123456") {
		if strings.Contains(all, strings.ToLower(v)) {
			t.Errorf("%q is stored in the outbox, the audit or the log", v)
		}
	}
	if stored == " " {
		t.Error("nothing stored: the check saw no rows")
	}
}

// field returns err's VALIDATION_FAILED fields as "field: code".
func field(err error) string {
	var de *domain.Error
	if !asDomain(err, &de) {
		return fmt.Sprint(err)
	}
	s := string(de.Code)
	for _, f := range de.Fields {
		s += " " + f.Field + ": " + f.Code
	}
	return s
}

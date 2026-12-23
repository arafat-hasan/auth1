package app_test

import (
	"crypto/rand"
	"encoding/json"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/password"
)

// completeEnv is the second-factor environment with the registration built on the same database
// and sign-in: web is optional and secure requires MFA; both register with the role member.
type completeEnv struct {
	*mfaEnv
	reg     *app.Registration
	regDeps app.RegistrationDeps
	regOpts app.RegistrationOptions
}

func newCompleteEnv(t *testing.T) *completeEnv {
	t.Helper()
	e := &completeEnv{mfaEnv: newMFAEnv(t)}
	types, errs := message.NewTypes(nil)
	if errs != nil {
		t.Fatal(errs)
	}
	ids := system.UUIDv7{}
	outbox := postgres.NewOutbox(e.db, ids)
	ch, err := app.NewChallenges(e.flows, outbox, app.NewMessages(types), e.mac, ids, e.clock, rand.Reader, challengeRules)
	if err != nil {
		t.Fatal(err)
	}
	e.regDeps = app.RegistrationDeps{
		UnitOfWork: e.uow, Accounts: e.accounts, Flows: e.flows, Challenges: ch, Outbox: outbox, Audit: e.audit,
		Hasher: pgHasher{}, Registry: e.deps.Registry, Limits: e.deps.Limits, IDs: ids, Clock: e.clock,
		Rand: rand.Reader, MAC: e.mac, Logger: e.deps.Logger, SignIn: e.signIn, EmailChange: noEmailChange{},
	}
	e.regOpts = app.RegistrationOptions{
		Clients: map[string]app.RegistrationClient{
			"web":    {ID: "web", SelfRegistration: true, DefaultRoles: []string{"member"}},
			"secure": {ID: "secure", SelfRegistration: true, DefaultRoles: []string{"member"}},
		},
		Origins: testOrigins, Locales: []string{"en-GB"}, FlowTTL: 24 * time.Hour, Password: password.Policy{MinLength: 12, MaxLength: 128},
		FactorLimit: account.FactorLimit{Limit: 10, Window: time.Hour},
	}
	if e.reg, err = app.NewRegistration(e.regDeps, e.regOpts); err != nil {
		t.Fatal(err)
	}
	return e
}

// registration is a registration started by the test: its flow, handle and account.
type registration struct {
	flowID    uuid.UUID
	handle    flow.Secret
	accountID uuid.UUID
}

// start registers email on client, without verifying it.
func (e *completeEnv) start(t *testing.T, client, email string) registration {
	t.Helper()
	s, err := e.reg.Start(t.Context(), app.StartRegistration{ClientID: client, DisplayName: "Grace", Locale: "en-GB",
		Identifiers: map[string]string{"email": email}, Password: flow.Secret(mfaPassword), IP: mfaIP})
	if err != nil {
		t.Fatal(err)
	}
	r := registration{flowID: s.FlowID, handle: s.Handle}
	if err := e.su.QueryRowContext(t.Context(), "SELECT account_id FROM flows WHERE id = ?", s.FlowID).Scan(&r.accountID); err != nil {
		t.Fatal(err)
	}
	return r
}

// verified registers email on client and verifies it with the code it was sent.
func (e *completeEnv) verified(t *testing.T, client, email string) registration {
	t.Helper()
	r := e.start(t, client, email)
	var chID uuid.UUID
	var sealed []byte
	if err := e.su.QueryRowContext(t.Context(), "SELECT id, secret FROM challenges WHERE flow_id = ?", r.flowID).
		Scan(&chID, &sealed); err != nil {
		t.Fatal(err)
	}
	code, err := e.fc.Open(app.NewPlace("challenges", "secret", chID), sealed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.reg.VerifyCode(t.Context(), app.VerifyRegistrationCode{FlowID: r.flowID, Handle: r.handle,
		IdentifierType: "email", Code: code, IP: mfaIP}); err != nil {
		t.Fatal(err)
	}
	return r
}

// complete completes r.
func (e *completeEnv) complete(t *testing.T, r registration) (app.SignInResult, error) {
	t.Helper()
	return e.reg.Complete(t.Context(), app.CompleteRegistration{FlowID: r.flowID, Handle: r.handle, IP: mfaIP})
}

// accountRow is what completion changes on the account.
type accountRow struct {
	Status  string
	Version int64
	Roles   []string
}

func (e *completeEnv) accountRow(t *testing.T, id uuid.UUID) accountRow {
	t.Helper()
	var r accountRow
	var roles string
	if err := e.su.QueryRowContext(t.Context(), `
		SELECT a.status, a.version, coalesce((SELECT string_agg(role, ',' ORDER BY role) FROM account_roles WHERE account_id = a.id), '')
		FROM accounts a WHERE a.id = ?`, id).Scan(&r.Status, &r.Version, &roles); err != nil {
		t.Fatal(err)
	}
	if roles != "" {
		r.Roles = slices.Sorted(slices.Values(splitComma(roles)))
	}
	return r
}

func splitComma(s string) []string {
	var out []string
	start := 0
	for i := range len(s) {
		if s[i] == ',' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// event is an event row of the outbox.
type event struct {
	Version int64
	Data    map[string]any
}

// events returns the account's events of eventType, oldest first.
func (e *mfaEnv) events(t *testing.T, id uuid.UUID, eventType string) []event {
	t.Helper()
	rows, err := e.su.QueryContext(t.Context(),
		"SELECT account_version, body FROM outbox WHERE destination = 'event' AND subject = ? AND type = ? ORDER BY account_version",
		id, eventType)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []event
	for rows.Next() {
		var ev event
		var body []byte
		if err := rows.Scan(&ev.Version, &body); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(body, &ev.Data); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

// audits returns the outcome and details of the audit rows with action, oldest first.
func (e *mfaEnv) audits(t *testing.T, action string) []map[string]any {
	t.Helper()
	rows, err := e.su.QueryContext(t.Context(), "SELECT outcome, details FROM auth_audit WHERE action = ? ORDER BY id", action)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var outcome string
		var raw []byte
		if err := rows.Scan(&outcome, &raw); err != nil {
			t.Fatal(err)
		}
		d := map[string]any{}
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		d["outcome"] = outcome
		out = append(out, d)
	}
	return out
}

// TestCompleteRegistrationOptional: on an optional client completion activates the account with
// the client's default roles, completes the flow, emits account.registered at the account's
// version, audits, and signs in with amr ["pwd"].
func TestCompleteRegistrationOptional(t *testing.T) {
	e := newCompleteEnv(t)
	r := e.verified(t, "web", "grace@example.org")
	res, err := e.complete(t, r)
	if err != nil {
		t.Fatal(err)
	}
	if res.Step != nil || res.Tokens == nil {
		t.Fatalf("result %+v", res)
	}
	row := e.accountRow(t, r.accountID)
	if row.Status != "active" || !slices.Equal(row.Roles, []string{"member"}) {
		t.Errorf("account %+v", row)
	}
	if completed, _, _, _ := e.flowState(t, r.flowID); !completed {
		t.Error("registration flow not completed")
	}
	evs := e.events(t, r.accountID, app.EventRegistered)
	if len(evs) != 1 {
		t.Fatalf("%d account.registered events", len(evs))
	}
	d := evs[0].Data
	if d["account_id"] != r.accountID.String() || d["client_id"] != "web" || d["locale"] != "en-GB" ||
		len(d["roles"].([]any)) != 1 || d["roles"].([]any)[0] != "member" {
		t.Errorf("event data %v", d)
	}
	if last := e.lastEventVersion(t, r.accountID); evs[0].Version > row.Version || last != row.Version {
		t.Errorf("event version %d, last %d, account version %d", evs[0].Version, last, row.Version)
	}
	if a := e.audits(t, "registration.complete"); len(a) != 1 || a[0]["outcome"] != "success" || a[0]["flow_id"] != r.flowID.String() {
		t.Errorf("audit %v", a)
	}
	if s := e.session(t, res.Tokens.SessionID); !slices.Equal(s.AMR, []string{"pwd"}) || s.UserAgent != "" {
		t.Errorf("session %+v", s)
	}
}

// lastEventVersion is the account_version of the account's newest event.
func (e *mfaEnv) lastEventVersion(t *testing.T, id uuid.UUID) int64 {
	t.Helper()
	var v int64
	if err := e.su.QueryRowContext(t.Context(),
		"SELECT max(account_version) FROM outbox WHERE destination = 'event' AND subject = ?", id).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestCompleteRegistrationRequired: on a client with mfa: required completion activates the
// account and answers MFA_ENROLMENT_REQUIRED with a sign_in flow at enrolment, and no session
// exists (I-16).
func TestCompleteRegistrationRequired(t *testing.T) {
	e := newCompleteEnv(t)
	r := e.verified(t, "secure", "grace@example.org")
	res, err := e.complete(t, r)
	if err != nil {
		t.Fatal(err)
	}
	if res.Tokens != nil || res.Step == nil || res.Step.Code != app.StepMFAEnrolmentRequired {
		t.Fatalf("result %+v", res)
	}
	kind, st := e.signInFlowState(t, res.Step.FlowID)
	if kind != "sign_in" || st["step"] != "enrolment" || st["first_factor"] != "pwd" {
		t.Errorf("flow %s %v", kind, st)
	}
	if n := e.sessions(t, r.accountID); n != 0 {
		t.Errorf("%d sessions before enrolment (I-16)", n)
	}
	if row := e.accountRow(t, r.accountID); row.Status != "active" {
		t.Errorf("account %+v", row)
	}
	if a := e.audits(t, "registration.complete"); len(a) != 1 || a[0]["step"] != "MFA_ENROLMENT_REQUIRED" {
		t.Errorf("audit %v", a)
	}
}

// TestCompleteRegistrationIncomplete: with an identifier still unverified, completion answers
// VERIFICATION_INCOMPLETE and changes nothing.
func TestCompleteRegistrationIncomplete(t *testing.T) {
	e := newCompleteEnv(t)
	r := e.start(t, "web", "grace@example.org")
	before := e.accountRow(t, r.accountID)
	_, err := e.complete(t, r)
	checkDomainCode(t, "complete", err, domain.CodeVerificationIncomplete)
	if after := e.accountRow(t, r.accountID); after.Status != "pending" || after.Version != before.Version || len(after.Roles) != len(before.Roles) {
		t.Errorf("account %+v, before %+v", after, before)
	}
	if completed, cancelled, _, _ := e.flowState(t, r.flowID); completed || cancelled {
		t.Error("flow closed")
	}
	if evs := e.events(t, r.accountID, app.EventRegistered); len(evs) != 0 {
		t.Errorf("%d events", len(evs))
	}
	if a := e.audits(t, "registration.complete"); len(a) != 1 || a[0]["code"] != "VERIFICATION_INCOMPLETE" {
		t.Errorf("audit %v", a)
	}
}

// TestCompleteRegistrationMisses: every flow that cannot complete answers the same
// CHALLENGE_CLOSED (I-20).
func TestCompleteRegistrationMisses(t *testing.T) {
	e := newCompleteEnv(t)
	for _, tc := range []struct {
		name string
		make func(t *testing.T) registration
	}{
		{"unknown flow", func(t *testing.T) registration {
			r := e.verified(t, "web", "a@example.org")
			r.flowID = uuid.New()
			return r
		}},
		{"wrong handle", func(t *testing.T) registration {
			r := e.verified(t, "web", "b@example.org")
			r.handle = flow.Secret("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
			return r
		}},
		{"expired", func(t *testing.T) registration {
			r := e.verified(t, "web", "c@example.org")
			e.exec(t, "UPDATE flows SET expires_at = now() - interval '1 second' WHERE id = ?", r.flowID)
			return r
		}},
		{"completed", func(t *testing.T) registration {
			r := e.verified(t, "web", "d@example.org")
			if _, err := e.complete(t, r); err != nil {
				t.Fatal(err)
			}
			return r
		}},
		{"invitation", func(t *testing.T) registration {
			r := e.verified(t, "web", "e@example.org")
			e.exec(t, `UPDATE flows SET kind = 'invitation', state = '{"roles":["member"],"accepted":true,"pending_types":[]}' WHERE id = ?`, r.flowID)
			return r
		}},
		{"sign_in handle", func(t *testing.T) registration {
			step := e.password(t, "web", "")
			var id uuid.UUID
			if err := e.su.QueryRowContext(t.Context(), "SELECT account_id FROM flows WHERE id = ?", step.FlowID).Scan(&id); err != nil {
				t.Fatal(err)
			}
			return registration{flowID: step.FlowID, handle: step.Handle, accountID: id}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.make(t)
			_, err := e.complete(t, r)
			checkDomainCode(t, "complete", err, domain.CodeChallengeClosed)
		})
	}
}

// TestCompleteRegistrationTwiceConcurrent: two completions of one registration at once: one
// signs in, the other finds the flow closed; one event and one session.
func TestCompleteRegistrationTwiceConcurrent(t *testing.T) {
	e := newCompleteEnv(t)
	r := e.verified(t, "web", "grace@example.org")
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Go(func() { _, errs[i] = e.complete(t, r) })
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		if err == nil {
			ok++
		} else {
			checkDomainCode(t, "the other completion", err, domain.CodeChallengeClosed)
		}
	}
	if ok != 1 {
		t.Errorf("%d completions succeeded: %v", ok, errs)
	}
	if n := len(e.events(t, r.accountID, app.EventRegistered)); n != 1 {
		t.Errorf("%d events", n)
	}
	if n := e.sessions(t, r.accountID); n != 1 {
		t.Errorf("%d sessions", n)
	}
}

// TestCompleteRegistrationNotPending: an open registration whose account is no longer pending
// answers CHALLENGE_CLOSED and changes nothing: no role granted, no event, no version move.
func TestCompleteRegistrationNotPending(t *testing.T) {
	e := newCompleteEnv(t)
	r := e.verified(t, "web", "grace@example.org")
	e.exec(t, "UPDATE accounts SET status = 'active' WHERE id = ?", r.accountID)
	before := e.accountRow(t, r.accountID)
	_, err := e.complete(t, r)
	checkDomainCode(t, "complete", err, domain.CodeChallengeClosed)
	if after := e.accountRow(t, r.accountID); after.Version != before.Version || len(after.Roles) != 0 {
		t.Errorf("account %+v, before %+v", after, before)
	}
	if evs := e.events(t, r.accountID, app.EventRegistered); len(evs) != 0 {
		t.Errorf("%d events", len(evs))
	}
	if completed, cancelled, _, _ := e.flowState(t, r.flowID); completed || cancelled {
		t.Error("flow closed")
	}
}

// TestCompleteRegistrationAtomic: when the sign-in cannot complete (the issuer fails), nothing of
// the completion stands: the account pending without roles, the flow open, no event, no session.
func TestCompleteRegistrationAtomic(t *testing.T) {
	e := newCompleteEnv(t)
	r := e.verified(t, "web", "grace@example.org")
	d := e.deps
	d.Access = failAccess{}
	signIn, err := app.NewSignIn(d, e.opts)
	if err != nil {
		t.Fatal(err)
	}
	rd := e.regDeps
	rd.SignIn = signIn
	reg, err := app.NewRegistration(rd, e.regOpts)
	if err != nil {
		t.Fatal(err)
	}
	before := e.accountRow(t, r.accountID)
	if _, err := reg.Complete(t.Context(), app.CompleteRegistration{FlowID: r.flowID, Handle: r.handle, IP: mfaIP}); err == nil {
		t.Fatal("complete succeeded with a failing issuer")
	}
	if after := e.accountRow(t, r.accountID); after.Status != "pending" || after.Version != before.Version || len(after.Roles) != 0 {
		t.Errorf("account %+v, before %+v", after, before)
	}
	if completed, cancelled, _, _ := e.flowState(t, r.flowID); completed || cancelled {
		t.Error("flow closed")
	}
	if evs := e.events(t, r.accountID, app.EventRegistered); len(evs) != 0 {
		t.Errorf("%d events", len(evs))
	}
	if n := e.sessions(t, r.accountID); n != 0 {
		t.Errorf("%d sessions", n)
	}
}

// TestCompleteRegistrationStoreDownNotAudited: a transaction the database cannot open is a
// failure (UNAVAILABLE), not a refusal, and is not audited.
func TestCompleteRegistrationStoreDownNotAudited(t *testing.T) {
	e := newCompleteEnv(t)
	r := e.verified(t, "web", "grace@example.org")
	rd := e.regDeps
	rd.UnitOfWork = downUoW{}
	reg, err := app.NewRegistration(rd, e.regOpts)
	if err != nil {
		t.Fatal(err)
	}
	_, err = reg.Complete(t.Context(), app.CompleteRegistration{FlowID: r.flowID, Handle: r.handle, IP: mfaIP})
	checkDomainCode(t, "complete", err, domain.CodeUnavailable)
	if a := e.audits(t, "registration.complete"); len(a) != 0 {
		t.Errorf("audit %v", a)
	}
}

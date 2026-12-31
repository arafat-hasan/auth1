package app_test

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/amqp"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/password"
	"github.com/arafat-hasan/auth1/internal/testing/eventtest"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
)

// The identifier-change tests run on the reauthentication environment: accountID holds mfaEmail
// and a TOTP factor, plainID enrolEmail and none; neither has a phone. The deployment has email
// and phone (+44), and only the client web has a link base.

const (
	phoneTTL = 15 * time.Minute
	oldPhone = "+447400111222"
)

type identifierEnv struct {
	*reauthEnv
	ideps  app.IdentifierChangeDeps
	iopts  app.IdentifierChangeOptions
	change *app.IdentifierChange
	reg    *app.Registration // confirms the links

	regDeps app.RegistrationDeps
	regOpts app.RegistrationOptions
}

// identifierOption changes the dependencies or options before the use case is built.
type identifierOption func(e *identifierEnv)

// withNotify is identifier_changes.confirm_old_email: notify.
func withNotify(e *identifierEnv) { e.iopts.ConfirmOld = flow.ConfirmOldNotify }

// identifierRegistry is a registry of the named types.
func identifierRegistry(t *testing.T, types ...string) *identifier.Registry {
	t.Helper()
	all := map[string]identifier.Policy{
		"email": {Verify: flow.MethodEmailLink, SignIn: true},
		"phone": {Verify: flow.MethodSMSOTP, CallingCodes: []string{"44"}},
	}
	policies := map[string]identifier.Policy{}
	for _, n := range types {
		policies[n] = all[n]
	}
	r, err := identifier.NewRegistry(identifier.Builtin(), policies)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// withTypes gives the deployment these identifier types alone.
func withTypes(t *testing.T, types ...string) identifierOption {
	return func(e *identifierEnv) {
		e.ideps.Registry = identifierRegistry(t, types...)
		names, errs := message.NewTypes(nil)
		if errs != nil {
			t.Fatal(errs)
		}
		var err error
		if e.ideps.Notices, err = app.NewNotices(e.repo, e.ideps.Outbox, app.NewMessages(names), e.ideps.Registry, e.clock,
			e.sms, app.NoticeOptions{RetiredAddressWindow: window}); err != nil {
			t.Fatal(err)
		}
	}
}

func newIdentifierEnv(t *testing.T, opts ...identifierOption) *identifierEnv {
	t.Helper()
	e := &identifierEnv{reauthEnv: newReauthEnv(t)}
	ids := system.UUIDv7{}
	e.ideps = app.IdentifierChangeDeps{
		Reauth: e.reauth, UnitOfWork: e.uow, Savepoints: e.uow, Accounts: e.accounts, Flows: e.flows,
		Challenges: challengesOn(t, e.mfaEnv, e.flows, challengeRules), Factors: e.factors, Outbox: postgres.NewOutbox(e.db, ids),
		Audit: e.audit, Limits: e.deps.Limits, MAC: e.mac, IDs: ids, Clock: e.clock, Rand: rand.Reader,
		Logger: slog.New(slog.NewTextHandler(e.logs, nil)),
	}
	withTypes(t, "email", "phone")(e)
	e.iopts = app.IdentifierChangeOptions{ConfirmOld: flow.ConfirmOldRequired, PhoneFlowTTL: phoneTTL,
		LinkClients: map[string]bool{"web": true, "native": false}}
	for _, o := range opts {
		o(e)
	}
	var err error
	if e.change, err = app.NewIdentifierChange(e.ideps, e.iopts); err != nil {
		t.Fatal(err)
	}
	e.regDeps = app.RegistrationDeps{
		UnitOfWork: e.uow, Accounts: e.accounts, Flows: e.flows, Challenges: e.ideps.Challenges, Outbox: e.ideps.Outbox,
		Audit: e.audit, Hasher: e.hasher, Registry: e.ideps.Registry, Limits: e.deps.Limits, Bots: &fakes.BotDefence{}, IDs: ids, Clock: e.clock,
		Rand: rand.Reader, MAC: e.mac, Logger: e.ideps.Logger, SignIn: noSignIn{}, EmailChange: e.change, Metrics: e.metrics,
	}
	e.regOpts = app.RegistrationOptions{
		Clients: map[string]app.RegistrationClient{"web": {ID: "web", SelfRegistration: true}}, Origins: testOrigins,
		Locales: []string{"en-GB"}, FlowTTL: 24 * time.Hour, Password: password.Policy{MinLength: 12, MaxLength: 128},
		FactorLimit: account.FactorLimit{Limit: 10, Window: time.Hour},
	}
	if e.reg, err = app.NewRegistration(e.regDeps, e.regOpts); err != nil {
		t.Fatal(err)
	}
	return e
}

// changeMeta is the tests' request: no Origin, as a native call.
var changeMeta = app.RequestMeta{IP: mfaIP}

// startEmail starts a change of plainID's email to value.
func (e *identifierEnv) startEmail(t *testing.T, value string) (app.ChangeStarted, error) {
	t.Helper()
	cur, _ := e.browser(t, e.plainID)
	return e.change.StartEmail(t.Context(), cur, app.StartChange{Proof: proof(mfaPassword), NewValue: value, Meta: changeMeta})
}

// mustStartEmail is startEmail, which must succeed.
func (e *identifierEnv) mustStartEmail(t *testing.T, value string) app.ChangeStarted {
	t.Helper()
	s, err := e.startEmail(t, value)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// fieldsOf returns the field errors of err.
func fieldsOf(err error) []domain.FieldError {
	var de *domain.Error
	if !errors.As(err, &de) {
		return nil
	}
	return de.Fields
}

// changeChallenge is a stored challenge of a flow.
type changeChallenge struct {
	ID       uuid.UUID
	Secret   []byte // sealed
	Consumed bool
	Closed   bool
	Sends    int
}

// challenge reads the flow's newest challenge of purpose.
func (e *identifierEnv) challenge(t *testing.T, flowID uuid.UUID, p flow.Purpose) changeChallenge {
	t.Helper()
	var r changeChallenge
	if err := e.su.QueryRowContext(t.Context(), `SELECT id, secret, consumed_at IS NOT NULL, closed_at IS NOT NULL, sends
		FROM challenges WHERE flow_id = ? AND purpose = ? ORDER BY id DESC LIMIT 1`, flowID, string(p)).
		Scan(&r.ID, &r.Secret, &r.Consumed, &r.Closed, &r.Sends); err != nil {
		t.Fatalf("%s challenge: %v", p, err)
	}
	return r
}

// secret returns the open challenge's code or token, as its message carries it.
func (e *identifierEnv) secret(t *testing.T, flowID uuid.UUID, p flow.Purpose) flow.Secret {
	t.Helper()
	r := e.challenge(t, flowID, p)
	plain, err := e.fc.Open(app.NewPlace("challenges", "secret", r.ID), r.Secret)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

// flowEnd returns "open", "completed" or the flow's close reason.
func (e *identifierEnv) flowEnd(t *testing.T, id uuid.UUID) string {
	t.Helper()
	var s string
	if err := e.su.QueryRowContext(t.Context(), `SELECT CASE WHEN completed_at IS NOT NULL THEN 'completed'
		WHEN cancelled_at IS NOT NULL THEN close_reason ELSE 'open' END FROM flows WHERE id = ?`, id).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

// value returns the account's current, verified value of type typ, "" when it has none.
func (e *identifierEnv) value(t *testing.T, id uuid.UUID, typ string) string {
	t.Helper()
	ids, err := e.repo.Identifiers(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ids {
		if i.Type == typ && i.VerifiedAt != nil {
			return i.Value
		}
	}
	return ""
}

// identifierID returns the id of the account's current identifier of type typ.
func (e *identifierEnv) identifierID(t *testing.T, id uuid.UUID, typ string) uuid.UUID {
	t.Helper()
	var out uuid.UUID
	if err := e.su.QueryRowContext(t.Context(),
		"SELECT id FROM identifiers WHERE account_id = ? AND type = ? AND retired_at IS NULL", id, typ).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

// messages returns the type and recipient of every delivery written, by type, then oldest first.
func (e *identifierEnv) messages(t *testing.T) []string {
	t.Helper()
	var out []string
	if err := e.su.NewRaw(`SELECT body->>'type' || ' ' || (body->>'recipient') FROM outbox
		WHERE destination = 'delivery' ORDER BY body->>'type', id`).Scan(t.Context(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// leaksNothing fails when an outbox row, an audit row, a log line or an error of errs holds one of
// values (G-6).
func (e *identifierEnv) leaksNothing(t *testing.T, errs []error, values ...string) {
	t.Helper()
	var stored string
	if err := e.su.QueryRowContext(t.Context(), `SELECT coalesce((SELECT string_agg(o::text, ' ') FROM outbox o), '') ||
		coalesce((SELECT string_agg(a::text, ' ') FROM auth_audit a), '')`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{"outbox or audit": stored, "logs": e.logs.String()}
	for _, err := range errs {
		if err != nil {
			texts["error"] += err.Error() + "\n"
		}
	}
	for where, text := range texts {
		for _, v := range values {
			if strings.Contains(text, v) {
				t.Errorf("%s holds the address %s", where, v)
			}
		}
	}
}

// refusedAudit checks that the newest entry of action is a refusal of the flow with code.
func (e *identifierEnv) refusedAudit(t *testing.T, action string, flowID uuid.UUID, code domain.Code) {
	t.Helper()
	if a := e.last(t, action); a["outcome"] != "failure" || a["code"] != string(code) || a["flow_id"] != flowID.String() {
		t.Errorf("%s audit %v; want a failure with %s on the flow", action, a, code)
	}
}

// appliedAudit checks the newest entry of action: the account id made the change of its identifier
// of type typ, from old to the current one.
func (e *identifierEnv) appliedAudit(t *testing.T, action string, id uuid.UUID, typ string, old uuid.UUID) {
	t.Helper()
	var kind, actor string
	if err := e.su.QueryRowContext(t.Context(), "SELECT actor_kind, actor_id FROM auth_audit WHERE action = ? ORDER BY id DESC LIMIT 1",
		action).Scan(&kind, &actor); err != nil {
		t.Fatal(err)
	}
	if kind != "account" || actor != id.String() {
		t.Errorf("%s audited as %s %s; want the account", action, kind, actor)
	}
	a := e.last(t, action)
	if a["identifier_type"] != typ || a["identifier_id"] != e.identifierID(t, id, typ).String() || a["previous_identifier_id"] != old.String() {
		t.Errorf("%s audit %v; want the %s's new and previous ids", action, a, typ)
	}
}

// link confirms token as an emailed link.
func (e *identifierEnv) link(t *testing.T, token flow.Secret) (app.LinkConfirmed, error) {
	t.Helper()
	return e.reg.ConfirmLink(t.Context(), app.ConfirmLink{Token: token, IP: mfaIP})
}

// changedEvents returns the data of the account's account.identifier_changed events, each checked
// against the contract.
func (e *identifierEnv) changedEvents(t *testing.T, id uuid.UUID) []map[string]any {
	t.Helper()
	v := eventtest.New(t)
	var out []map[string]any
	for _, ev := range e.events(t, id, app.EventIdentifierChanged) {
		data, err := json.Marshal(ev.Data)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := amqp.Envelope(app.EventRow{ID: id, Type: app.EventIdentifierChanged, AccountID: id,
			AccountVersion: ev.Version, Time: time.Now(), Data: data}, "/auth1", 1)
		if err != nil {
			t.Fatal(err)
		}
		v.Check(t, msg.Body)
		out = append(out, ev.Data)
	}
	return out
}

// changedNotices returns the values the resolver gives the notification service for the recipients
// of the identifier_changed notices, oldest first.
func (e *identifierEnv) changedNotices(t *testing.T) []string {
	t.Helper()
	return e.noticeValues(t, "auth.notice_identifier_changed")
}

// noticeValues is changedNotices for the notices of type typ.
func (e *identifierEnv) noticeValues(t *testing.T, typ string) []string {
	t.Helper()
	r, err := app.NewResolver(app.ResolverOptions{Store: postgres.NewDeliveryReferences(e.db, e.fc, e.ideps.Logger),
		Audit: e.audit, Links: map[string]string{"web": "https://web.example.com"}, RetiredWindow: window, Logger: e.ideps.Logger})
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct{ RequestID, Recipient string }
	if err := e.su.NewRaw(`SELECT body->>'request_id' AS request_id, body->>'recipient' AS recipient FROM outbox
		WHERE body->>'type' = ? ORDER BY id`, typ).Scan(t.Context(), &rows); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, row := range rows {
		res, err := r.Hook(t.Context(), app.HookRequest{RequestID: row.RequestID, Type: typ, References: []string{row.Recipient}, CallerID: "notifier"})
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, res.Values[row.Recipient])
	}
	return out
}

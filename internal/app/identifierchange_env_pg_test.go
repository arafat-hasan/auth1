package app_test

import (
	"crypto/rand"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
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
		e.ideps.Notices = app.NewNotices(e.repo, e.ideps.Outbox, app.NewMessages(names), e.ideps.Registry, e.clock,
			app.NoticeOptions{RetiredAddressWindow: window})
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
		LinkClients: map[string]bool{"web": true}}
	for _, o := range opts {
		o(e)
	}
	var err error
	if e.change, err = app.NewIdentifierChange(e.ideps, e.iopts); err != nil {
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

// challengeRow is a stored challenge of a flow.
type challengeRow struct {
	ID       uuid.UUID
	Secret   []byte // sealed
	Consumed bool
	Closed   bool
	Sends    int
}

// challenge reads the flow's newest challenge of purpose.
func (e *identifierEnv) challenge(t *testing.T, flowID uuid.UUID, p flow.Purpose) challengeRow {
	t.Helper()
	var r challengeRow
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

// messages returns the type and recipient of every delivery written, oldest first.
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

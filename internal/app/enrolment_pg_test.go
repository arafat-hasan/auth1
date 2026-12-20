package app_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/mfa"
)

// enrolEmail is the account the enrolment tests enrol: active, without TOTP.
const enrolEmail = "enrol@example.org"

// enrolEnv is the second-factor environment with forced enrolment: issuer Example, the email
// label and 10 recovery codes.
type enrolEnv struct {
	*mfaEnv
	enrol    *app.Enrolment
	enrolDep app.EnrolmentDeps
	enrolOpt app.EnrolmentOptions
	plainID  uuid.UUID // the account without TOTP
}

func newEnrolEnv(t *testing.T) *enrolEnv {
	t.Helper()
	return newEnrolEnvWith(t, app.TOTPLabelEmail)
}

func newEnrolEnvWith(t *testing.T, label app.TOTPLabel) *enrolEnv {
	t.Helper()
	e := &enrolEnv{mfaEnv: newMFAEnv(t)}
	e.plainID = e.newAccount(t, enrolEmail, false)
	ids := system.UUIDv7{}
	e.enrolDep = app.EnrolmentDeps{
		UnitOfWork: e.uow, Accounts: e.accounts, Flows: e.flows, Factors: e.factors, SignIn: e.signIn,
		Outbox: postgres.NewOutbox(e.db, ids), Notices: e.deps.Notices, MAC: e.mac, Audit: e.audit,
		Limits: e.deps.Limits, IDs: ids, Clock: e.clock, Rand: rand.Reader, Logger: e.deps.Logger,
	}
	e.enrolOpt = app.EnrolmentOptions{Issuer: "Example", Label: label, RecoveryCodes: 10}
	var err error
	if e.enrol, err = app.NewEnrolment(e.enrolDep, e.enrolOpt); err != nil {
		t.Fatal(err)
	}
	return e
}

// enrolStep signs the account without TOTP in on the secure client and returns its enrolment
// step.
func (e *enrolEnv) enrolStep(t *testing.T) app.SignInStep {
	t.Helper()
	res, err := e.signIn.Password(t.Context(), app.SignInPassword{ClientID: "secure", Type: "email", Value: enrolEmail,
		Password: flow.Secret(mfaPassword), UserAgent: "First/1.0", IP: mfaIP})
	if err != nil {
		t.Fatal(err)
	}
	if res.Step == nil || res.Step.Code != app.StepMFAEnrolmentRequired {
		t.Fatalf("sign-in on secure: %+v", res)
	}
	return *res.Step
}

// start starts enrolment on the flow under handle.
func (e *enrolEnv) start(t *testing.T, handle flow.Secret) app.TOTPSetup {
	t.Helper()
	s, err := e.enrol.Start(t.Context(), app.StartEnrolment{Handle: handle, IP: mfaIP})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// factorRow is the account's TOTP factor as stored.
type factorRow struct {
	Sealed    []byte
	Confirmed bool
	LastStep  *int64
}

func (e *enrolEnv) factorRow(t *testing.T, id uuid.UUID) (factorRow, bool) {
	t.Helper()
	var r factorRow
	err := e.su.QueryRowContext(t.Context(),
		"SELECT secret, confirmed_at IS NOT NULL, last_step FROM totp_factors WHERE account_id = ?", id).
		Scan(&r.Sealed, &r.Confirmed, &r.LastStep)
	if err != nil {
		if strings.Contains(err.Error(), "no rows") {
			return factorRow{}, false
		}
		t.Fatal(err)
	}
	return r, true
}

// secretOf decodes the setup's base32 secret.
func secretOf(t *testing.T, s app.TOTPSetup) []byte {
	t.Helper()
	u, err := url.Parse(s.URI)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := secretEncoding.DecodeString(u.Query().Get("secret"))
	if err != nil || mfa.EncodeSecret(raw) != s.Secret {
		t.Fatalf("URI secret %q, setup secret %q: %v", u.Query().Get("secret"), s.Secret, err)
	}
	return raw
}

// TestEnrolmentStart: a 160-bit secret in base32, the otpauth URI with the issuer and the email
// label, and an unconfirmed factor sealed at rest.
func TestEnrolmentStart(t *testing.T) {
	e := newEnrolEnv(t)
	step := e.enrolStep(t)
	s := e.start(t, step.Handle)
	if len(s.Secret) != 32 {
		t.Errorf("secret %d characters", len(s.Secret))
	}
	raw := secretOf(t, s)
	if want := mfa.URI("Example", enrolEmail, raw); s.URI != want {
		t.Errorf("URI %s, want %s", s.URI, want)
	}
	row, ok := e.factorRow(t, e.plainID)
	if !ok || row.Confirmed || row.LastStep != nil {
		t.Fatalf("factor %+v, %t", row, ok)
	}
	if bytes.Contains(row.Sealed, raw) {
		t.Error("the secret is stored in the clear")
	}
	plain, err := e.fc.Open(app.NewPlace("totp_factors", "secret", e.plainID), row.Sealed)
	if err != nil || !bytes.Equal(plain, raw) {
		t.Errorf("sealed secret opens to %x, %v", plain, err)
	}
	if completed, cancelled, _, _ := e.flowState(t, step.FlowID); completed || cancelled {
		t.Error("start closed the flow")
	}
	if n := e.sessions(t, e.plainID); n != 0 {
		t.Errorf("%d sessions after start (I-16)", n)
	}
	if a := e.audits(t, "sign_in.enrolment_start"); len(a) != 1 || a[0]["outcome"] != "success" || a[0]["flow_id"] != step.FlowID.String() {
		t.Errorf("audit %v", a)
	}
}

// TestEnrolmentStartEmailUnverified: with the email label and no verified email, the URI has no
// label.
func TestEnrolmentStartEmailUnverified(t *testing.T) {
	e := newEnrolEnv(t)
	step := e.enrolStep(t)
	e.exec(t, "UPDATE identifiers SET verified_at = NULL WHERE account_id = ?", e.plainID)
	s := e.start(t, step.Handle)
	if want := mfa.URI("Example", "", secretOf(t, s)); s.URI != want {
		t.Errorf("URI %s, want %s", s.URI, want)
	}
}

// TestEnrolmentStartReplaces: starting again before confirming replaces the secret.
func TestEnrolmentStartReplaces(t *testing.T) {
	e := newEnrolEnv(t)
	step := e.enrolStep(t)
	first := secretOf(t, e.start(t, step.Handle))
	second := secretOf(t, e.start(t, step.Handle))
	if bytes.Equal(first, second) {
		t.Fatal("the second start gave the same secret")
	}
	row, _ := e.factorRow(t, e.plainID)
	plain, err := e.fc.Open(app.NewPlace("totp_factors", "secret", e.plainID), row.Sealed)
	if err != nil || !bytes.Equal(plain, second) || row.Confirmed {
		t.Errorf("stored %x confirmed %t, want the second secret unconfirmed (%v)", plain, row.Confirmed, err)
	}
}

// TestEnrolmentStartLabels: the display name, or no label.
func TestEnrolmentStartLabels(t *testing.T) {
	for label, want := range map[app.TOTPLabel]string{app.TOTPLabelDisplayName: "Ada", app.TOTPLabelNone: ""} {
		t.Run(string(label), func(t *testing.T) {
			e := newEnrolEnvWith(t, label)
			s := e.start(t, e.enrolStep(t).Handle)
			if got := mfa.URI("Example", want, secretOf(t, s)); s.URI != got {
				t.Errorf("URI %s, want %s", s.URI, got)
			}
		})
	}
}

// TestEnrolmentStartNotThisStep: a flow at the second factor, a registration handle, a completed
// or an expired flow, and a handle that matches nothing all answer CHALLENGE_CLOSED (I-20), and
// store no factor.
func TestEnrolmentStartNotThisStep(t *testing.T) {
	e := newEnrolEnv(t)
	for _, tc := range []struct {
		name   string
		handle func(t *testing.T) flow.Secret
	}{
		{"second factor", func(t *testing.T) flow.Secret { return e.password(t, "secure", "").Handle }},
		{"no flow", func(*testing.T) flow.Secret { return flow.Secret(strings.Repeat("A", 43)) }},
		{"expired", func(t *testing.T) flow.Secret {
			s := e.enrolStep(t)
			e.exec(t, "UPDATE flows SET expires_at = now() - interval '1 second' WHERE id = ?", s.FlowID)
			return s.Handle
		}},
		{"completed", func(t *testing.T) flow.Secret {
			s := e.enrolStep(t)
			e.exec(t, "UPDATE flows SET completed_at = now() WHERE id = ?", s.FlowID)
			return s.Handle
		}},
		{"registration", func(t *testing.T) flow.Secret {
			s := e.enrolStep(t)
			e.exec(t, `UPDATE flows SET kind = 'registration', state = '{"pending_types":[]}' WHERE id = ?`, s.FlowID)
			return s.Handle
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handle := tc.handle(t)
			audits := len(e.audits(t, "sign_in.enrolment_start"))
			_, err := e.enrol.Start(t.Context(), app.StartEnrolment{Handle: handle, IP: mfaIP})
			checkDomainCode(t, "start", err, domain.CodeChallengeClosed)
			if a := e.audits(t, "sign_in.enrolment_start"); len(a) != audits+1 || a[len(a)-1]["outcome"] == "success" ||
				a[len(a)-1]["code"] != "CHALLENGE_CLOSED" {
				t.Errorf("audit %v", a)
			}
			if _, ok := e.factorRow(t, e.plainID); ok {
				t.Error("a factor was stored")
			}
		})
	}
}

// TestEnrolmentStartConfirmedMeanwhile: a factor confirmed since the flow opened (self-service
// on another device) answers CHALLENGE_CLOSED and is left as it is.
func TestEnrolmentStartConfirmedMeanwhile(t *testing.T) {
	e := newEnrolEnv(t)
	step := e.enrolStep(t)
	ctx := t.Context()
	if ok, err := e.repo.StartTOTP(ctx, e.plainID, mfaSecret); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ok, err := e.repo.ConfirmTOTP(ctx, e.plainID, mfa.Step(e.clock.Now())-10); err != nil || !ok {
		t.Fatal(ok, err)
	}
	before, _ := e.factorRow(t, e.plainID)
	_, err := e.enrol.Start(ctx, app.StartEnrolment{Handle: step.Handle, IP: mfaIP})
	checkDomainCode(t, "start", err, domain.CodeChallengeClosed)
	if after, _ := e.factorRow(t, e.plainID); !bytes.Equal(after.Sealed, before.Sealed) || !after.Confirmed {
		t.Error("the confirmed factor changed")
	}
}

// TestNewEnrolmentRefuses: missing dependencies are named; the options are checked.
func TestNewEnrolmentRefuses(t *testing.T) {
	e := newEnrolEnv(t)
	d := e.enrolDep
	d.SignIn, d.Outbox = nil, nil
	if _, err := app.NewEnrolment(d, e.enrolOpt); err == nil || !strings.Contains(err.Error(), "SignIn") ||
		!strings.Contains(err.Error(), "Outbox") {
		t.Errorf("NewEnrolment = %v; want SignIn and Outbox named", err)
	}
	for _, o := range []app.EnrolmentOptions{
		{Label: app.TOTPLabelEmail, RecoveryCodes: 10},
		{Issuer: "Example", Label: "phone", RecoveryCodes: 10},
		{Issuer: "Example", Label: app.TOTPLabelEmail},
	} {
		if _, err := app.NewEnrolment(e.enrolDep, o); err == nil {
			t.Errorf("NewEnrolment accepted %+v", o)
		}
	}
}

// secretEncoding is base32 without padding, as authenticators read a secret.
var secretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

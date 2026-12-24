package app_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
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

// TestRequestOTPSends: a verified sign-in identifier gets a code by the client's channel, on a
// sign_in flow at first_factor under the handle returned (TDD-02 §5.2).
func TestRequestOTPSends(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	for _, tt := range []struct {
		cmd     app.RequestSignInOTP
		first   string
		channel string
	}{
		{ask("sms-optional", " +44 7400 900222 "), "sms", "sms"},
		{askEmail("email-optional", " Enrol@Example.org "), "email", "email"},
	} {
		n := len(e.codes(t))
		c := e.sent(t, tt.cmd)
		if want := e.clock.Now().Add(5 * time.Minute); !c.ExpiresAt.Equal(want) || len(c.Handle) != 43 {
			t.Errorf("%s: expires %v, handle of %d; want the code's expiry %v and a handle", tt.first, c.ExpiresAt, len(c.Handle), want)
		}
		if want := tt.channel + " " + app.IdentifierRef(e.identifierID(t, e.plainID, tt.cmd.Type)); e.codes(t)[n] != want {
			t.Errorf("code sent to %q; want %q", e.codes(t)[n], want)
		}
		h := sha256.Sum256(c.Handle)
		f, err := e.flows.FindByHandle(t.Context(), h[:])
		if err != nil || f.ID != c.flowID || f.AccountID != e.plainID || f.ClientID != tt.cmd.ClientID {
			t.Fatalf("%s: the handle finds %+v, %v", tt.first, f, err)
		}
		if st, ok := f.State.(flow.SignInState); !ok || st.Step != flow.StepFirstFactor || string(st.FirstFactor) != tt.first {
			t.Errorf("%s: state %+v", tt.first, f.State)
		}
		if want := e.clock.Now().Add(10 * time.Minute); f.ExpiresAt.Sub(want).Abs() > time.Millisecond {
			t.Errorf("%s: the flow expires %v; want %v", tt.first, f.ExpiresAt, want)
		}
		if a := e.last(t, otpRequested); a["outcome"] != "success" || a["sent"] != true || a["flow_id"] != c.flowID.String() {
			t.Errorf("audit %v", a)
		}
	}
	e.leaksNothing(t, nil, plainPhone, enrolEmail)
}

// TestRequestOTPSilent: whatever sends nothing gets the same answer, and changes no table but the
// audit: no flow, challenge, delivery or account version (I-20, SDD §8.1).
func TestRequestOTPSilent(t *testing.T) {
	t.Parallel()
	const phone = plainPhone
	for name, tt := range map[string]struct {
		value   string
		skipped string
		setup   func(t *testing.T, e *otpEnv)
	}{
		"unknown":   {unknownPhone, "identifier", nil},
		"malformed": {"not a number", "identifier", nil},
		"unverified": {phone, "identifier", func(t *testing.T, e *otpEnv) {
			e.exec(t, "UPDATE identifiers SET verified_at = NULL WHERE account_id = ? AND type = 'phone'", e.plainID)
		}},
		"retired": {phone, "identifier", func(t *testing.T, e *otpEnv) {
			e.exec(t, "UPDATE identifiers SET retired_at = now() WHERE account_id = ? AND type = 'phone'", e.plainID)
		}},
		"pending": {phone, "status", func(t *testing.T, e *otpEnv) {
			e.exec(t, "UPDATE accounts SET status = 'pending' WHERE id = ?", e.plainID)
		}},
		"deleted": {phone, "status", func(t *testing.T, e *otpEnv) {
			e.exec(t, "UPDATE accounts SET status = 'deleted' WHERE id = ?", e.plainID)
		}},
		"suspended without restricted sign-in": {phone, "status", func(t *testing.T, e *otpEnv) {
			e.exec(t, "UPDATE accounts SET status = 'suspended', status_reason = 'x' WHERE id = ?", e.plainID)
			e.opts.RestrictedSignIn = false
			e.rebuild(t)
		}},
		"no allowed role": {phone, "roles", func(t *testing.T, e *otpEnv) {
			e.exec(t, "DELETE FROM account_roles WHERE account_id = ?", e.plainID)
		}},
		"too soon (L-7)": {phone, "send_limit", func(t *testing.T, e *otpEnv) { e.sent(t, ask("sms-optional", phone)) }},
		"cooldown (L-9)": {phone, "send_limit", func(t *testing.T, e *otpEnv) {
			e.sent(t, ask("sms-optional", phone))
			e.pastShortWindow(t)
			e.exec(t, "UPDATE challenges SET attempts = max_attempts, closed_at = now(), secret = NULL")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newOTPEnv(t)
			if tt.setup != nil {
				tt.setup(t, e)
			}
			before, rows := tables(t, e.su), len(e.audits(t, otpRequested))
			s, err := e.signIn.RequestOTP(t.Context(), ask("sms-optional", tt.value))
			if err != nil {
				t.Fatalf("RequestOTP = %v; want the same answer as a hit", err)
			}
			if want := e.clock.Now().Add(5 * time.Minute); !s.ExpiresAt.Equal(want) || len(s.Handle) != 43 {
				t.Errorf("expires %v, handle of %d; want %v and a handle", s.ExpiresAt, len(s.Handle), want)
			}
			if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
				t.Errorf("the request wrote (-before +after):\n%s", diff)
			}
			h := sha256.Sum256(s.Handle)
			_, err = e.flows.FindByHandle(t.Context(), h[:])
			checkDomainCode(t, "the handle", err, domain.CodeChallengeClosed)
			a := e.last(t, otpRequested)
			if len(e.audits(t, otpRequested)) != rows+1 || a["outcome"] != "success" || a["sent"] != false || a["skipped"] != tt.skipped {
				t.Errorf("audit %v; want one row, skipped %q", a, tt.skipped)
			}
			e.leaksNothing(t, nil, tt.value)
		})
	}
}

// TestRequestOTPRestricted: a suspended account that may sign in restricted gets a code.
func TestRequestOTPRestricted(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	e.exec(t, "UPDATE accounts SET status = 'suspended', status_reason = 'x' WHERE id = ?", e.plainID)
	e.sent(t, ask("sms-optional", plainPhone))
}

// TestRequestOTPRefused: the refusals say nothing about the account: they come before the lookup.
func TestRequestOTPRefused(t *testing.T) {
	t.Parallel()
	field := func(f string, c string) []domain.FieldError {
		return []domain.FieldError{{Field: f, Code: c}}
	}
	for name, tt := range map[string]struct {
		cmd    app.RequestSignInOTP
		limit  app.Rule
		code   domain.Code
		fields []domain.FieldError
	}{
		"unknown client":  {ask("nope", plainPhone), "", domain.CodeValidationFailed, field("client_id", domain.FieldUnknown)},
		"client without":  {ask("native", plainPhone), "", domain.CodeValidationFailed, field("client_id", domain.FieldNotAllowed)},
		"another channel": {askEmail("sms-optional", enrolEmail), "", domain.CodeValidationFailed, field("identifier.type", domain.FieldNotAllowed)},
		"unknown type": {app.RequestSignInOTP{ClientID: "sms-optional", Type: "username", Value: "x", IP: mfaIP}, "",
			domain.CodeValidationFailed, field("identifier.type", domain.FieldNotAllowed)},
		// The per-IP limits refuse a number without an account, and what is no number, as they do a known
		// one: a limit checked after the lookup would tell them apart (I-20).
		"L-2":            {ask("sms-optional", plainPhone), app.RuleSignInIP, domain.CodeRateLimited, nil},
		"L-2, unknown":   {ask("sms-optional", unknownPhone), app.RuleSignInIP, domain.CodeRateLimited, nil},
		"L-2, malformed": {ask("sms-optional", "no number"), app.RuleSignInIP, domain.CodeRateLimited, nil},
		"L-8":            {ask("sms-optional", plainPhone), app.RuleSendIP, domain.CodeRateLimited, nil},
		"L-8, unknown":   {ask("sms-optional", unknownPhone), app.RuleSendIP, domain.CodeRateLimited, nil},
		"L-8, malformed": {ask("sms-optional", "no number"), app.RuleSendIP, domain.CodeRateLimited, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newOTPEnv(t)
			if tt.limit != "" {
				e.exhaust(t, tt.limit)
			}
			before := tables(t, e.su)
			_, err := e.signIn.RequestOTP(t.Context(), tt.cmd)
			de := domainError(t, name, err, tt.code)
			if diff := cmp.Diff(tt.fields, de.Fields); diff != "" {
				t.Errorf("fields (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
				t.Errorf("a refusal wrote:\n%s", diff)
			}
			if tt.limit != "" && len(e.audits(t, otpRequested)) != 0 {
				t.Error("a per-IP refusal was audited")
			}
		})
	}
	t.Run("a type that does not sign in", func(t *testing.T) {
		t.Parallel()
		e := newOTPEnv(t)
		e.deps.Registry = identifierRegistry(t, "email", "phone")
		e.rebuild(t)
		_, err := e.signIn.RequestOTP(t.Context(), ask("sms-optional", plainPhone))
		if diff := cmp.Diff(field("identifier.type", domain.FieldNotAllowed), domainError(t, "request", err, domain.CodeValidationFailed).Fields); diff != "" {
			t.Errorf("fields (-want +got):\n%s", diff)
		}
	})
}

// TestRequestOTPOrigin: the client's own Origin passes; another client's is refused and audited.
func TestRequestOTPOrigin(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	cmd := ask("sms-optional", plainPhone)
	cmd.Origin = otherOrigin
	refusedOrigin(t, e.su, otpRequested, func() error { _, err := e.signIn.RequestOTP(t.Context(), cmd); return err })
	cmd.Origin = smsOrigin
	e.sent(t, cmd)
}

// TestRequestOTPMissTakesAddressLock: an unknown number waits for the per-address lock as a known
// one does (TDD-07 §5), so the lock does not tell them apart.
func TestRequestOTPMissTakesAddressLock(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	const value = unknownPhone
	tx, err := e.su.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(t.Context(),
		"SELECT pg_advisory_xact_lock(hashtextextended(encode(?::bytea, 'hex'), 0))", e.index(t, "phone", value)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := e.signIn.RequestOTP(t.Context(), ask("sms-optional", value)); done <- err }()
	select {
	case err := <-done:
		t.Fatalf("RequestOTP returned %v while the address lock was held", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestRequestOTPSharesBudget (I-21): the sends of other flows to the number count, so the hour's
// five hold across flows.
func TestRequestOTPSharesBudget(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	for range 3 {
		e.sent(t, ask("sms-optional", plainPhone))
		e.pastShortWindow(t)
	}
	// Two sends of another purpose to the same number.
	e.exec(t, "UPDATE challenges SET purpose = 'reset_step_up' WHERE id IN (SELECT id FROM challenges LIMIT 2)")
	for range 2 {
		e.sent(t, ask("sms-required", plainPhone))
		e.pastShortWindow(t)
	}
	if _, err := e.signIn.RequestOTP(t.Context(), ask("sms-optional", plainPhone)); err != nil {
		t.Fatal(err)
	}
	if n := len(e.codes(t)); n != 5 {
		t.Errorf("%d codes sent in the hour; want 5", n)
	}
}

// TestRequestOTPUnavailable: a store failure is a failure, for a hit and a miss alike, never a 202.
func TestRequestOTPUnavailable(t *testing.T) {
	t.Parallel()
	for _, table := range []string{"challenge_sends", "auth_audit"} {
		t.Run(table, func(t *testing.T) {
			t.Parallel()
			e := newOTPEnv(t)
			e.exec(t, "DELETE FROM account_roles WHERE account_id = ?", e.accountID) // skipped: roles
			e.exec(t, "ALTER TABLE "+table+" RENAME TO gone")
			for what, v := range map[string]string{"hit": plainPhone, "skipped": mfaPhone, "unknown": unknownPhone, "malformed": "x"} {
				if what == "malformed" && table == "challenge_sends" {
					continue // reads no table: it names no address
				}
				if _, err := e.signIn.RequestOTP(t.Context(), ask("sms-optional", v)); err == nil {
					t.Errorf("%s: RequestOTP answered while the store fails", what)
				}
			}
		})
	}
}

// TestOTPCommandsPrintNothing (G-6).
func TestOTPCommandsPrintNothing(t *testing.T) {
	t.Parallel()
	s := app.OTPStarted{Handle: flow.Secret("the-handle"), ExpiresAt: now}
	v := app.VerifySignInOTP{Handle: flow.Secret("the-handle"), Code: flow.Secret("the-code"), DeviceCookie: "the-cookie"}
	for _, v := range []any{ask("web", plainPhone), s, v} {
		var log bytes.Buffer
		slog.New(slog.NewJSONHandler(&log, nil)).Info("test", "value", v)
		out := map[string]string{"slog": log.String()}
		for _, f := range []string{"%v", "%+v", "%#v", "%s"} {
			out[f] = fmt.Sprintf(f, v)
		}
		for how, got := range out {
			for _, secret := range []string{plainPhone, "the-handle", "the-code", "the-cookie"} {
				if strings.Contains(got, secret) {
					t.Errorf("%s prints %q", how, got)
				}
			}
		}
	}
}

// goneAccounts finds no account to lock, as when it is purged after the lookup.
type goneAccounts struct{ app.Accounts }

func (goneAccounts) GetForUpdate(context.Context, uuid.UUID) (account.Account, error) {
	return account.Account{}, notFound()
}

// TestRequestOTPAccountGone: an account purged between the lookup and the lock is a miss, not a
// failure.
func TestRequestOTPAccountGone(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	e.deps.Accounts = goneAccounts{e.deps.Accounts}
	e.rebuild(t)
	if s, err := e.signIn.RequestOTP(t.Context(), ask("sms-optional", plainPhone)); err != nil || len(s.Handle) != 43 {
		t.Fatalf("RequestOTP = %v, %v; want the usual answer", s, err)
	}
	if a := e.last(t, otpRequested); a["skipped"] != "identifier" || len(e.codes(t)) != 0 {
		t.Errorf("audit %v, %d codes; want none sent", a, len(e.codes(t)))
	}
}

// hangUpUoW ends the request as its transaction ends.
type hangUpUoW struct {
	app.UnitOfWork
	hangUp context.CancelFunc
}

func (u hangUpUoW) Do(ctx context.Context, fn func(context.Context) error) error {
	defer u.hangUp()
	return u.UnitOfWork.Do(ctx, fn)
}

// TestRequestOTPAuditOutlivesCaller: a caller that hangs up after a request that sent nothing does
// not lose its audit entry.
func TestRequestOTPAuditOutlivesCaller(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.deps.UnitOfWork = hangUpUoW{e.deps.UnitOfWork, cancel}
	e.rebuild(t)
	if _, err := e.signIn.RequestOTP(ctx, ask("sms-optional", unknownPhone)); err != nil {
		t.Fatal(err)
	}
	if a := e.last(t, otpRequested); a["skipped"] != "identifier" {
		t.Errorf("audit %v", a)
	}
}

// TestRequestOTPRereadsIdentifier: a phone retired between the lookup and the account lock gets no
// code.
func TestRequestOTPRereadsIdentifier(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	e.deps.Accounts = &lockCounter{Accounts: e.deps.Accounts, before: func() {
		e.exec(t, "UPDATE identifiers SET retired_at = now() WHERE account_id = ? AND type = 'phone'", e.plainID)
	}}
	e.rebuild(t)
	if _, err := e.signIn.RequestOTP(t.Context(), ask("sms-optional", plainPhone)); err != nil {
		t.Fatal(err)
	}
	if n := len(e.codes(t)); n != 0 {
		t.Errorf("%d codes sent to a retired phone", n)
	}
	if a := e.last(t, otpRequested); a["sent"] != false || a["skipped"] != "identifier" {
		t.Errorf("audit %v; want skipped identifier", a)
	}
}

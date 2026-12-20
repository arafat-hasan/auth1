package app_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// afterFirst runs AfterFirstFactor for the account on client, in a transaction that locks the
// account first, as every caller does, and fails the test on a refusal.
func (e *mfaEnv) afterFirst(t *testing.T, id uuid.UUID, client string) app.SignInResult {
	t.Helper()
	res, answer := e.afterFirstAnswer(t, id, client)
	if answer != nil {
		t.Fatalf("AfterFirstFactor answered %v", answer)
	}
	return res
}

// afterFirstAnswer is afterFirst returning the refusal; the transaction commits either way.
func (e *mfaEnv) afterFirstAnswer(t *testing.T, id uuid.UUID, client string) (app.SignInResult, error) {
	t.Helper()
	var (
		res    app.SignInResult
		answer error
	)
	e.do(t, func(ctx context.Context) error {
		a, err := e.accounts.GetForUpdate(ctx, id)
		if err != nil {
			return err
		}
		res, answer, err = e.signIn.AfterFirstFactor(ctx, app.FirstFactorPassed{Account: a, ClientID: client,
			First: flow.FirstFactorPassword, UserAgent: "Next/1.0", IP: mfaIP})
		return err
	})
	return res, answer
}

// sessions counts the account's sessions.
func (e *mfaEnv) sessions(t *testing.T, id uuid.UUID) int {
	t.Helper()
	var n int
	if err := e.su.QueryRowContext(t.Context(), "SELECT count(*) FROM sessions WHERE account_id = ?", id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// signInFlowState returns the stored state of the sign_in flow id.
func (e *mfaEnv) signInFlowState(t *testing.T, id uuid.UUID) (kind string, st map[string]any) {
	t.Helper()
	var raw []byte
	if err := e.su.QueryRowContext(t.Context(), "SELECT kind, state FROM flows WHERE id = ?", id).Scan(&kind, &raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	return kind, st
}

// TestAfterFirstFactorEnrolment: on a client with mfa: required, an account without TOTP gets
// MFA_ENROLMENT_REQUIRED with a sign_in flow at enrolment, and no session (I-16).
func TestAfterFirstFactorEnrolment(t *testing.T) {
	e := newMFAEnv(t)
	id := e.newAccount(t, "plain@example.org", false)
	res := e.afterFirst(t, id, "secure")
	if res.Tokens != nil || res.Step == nil || res.Step.Code != app.StepMFAEnrolmentRequired || len(res.Step.Handle) != 43 {
		t.Fatalf("result %+v", res)
	}
	kind, st := e.signInFlowState(t, res.Step.FlowID)
	if kind != "sign_in" || st["step"] != "enrolment" || st["first_factor"] != "pwd" {
		t.Errorf("flow %s %v", kind, st)
	}
	if n := e.sessions(t, id); n != 0 {
		t.Errorf("%d sessions before enrolment (I-16)", n)
	}
}

// TestAfterFirstFactorSecondFactor: an account with TOTP gets MFA_REQUIRED on any client.
func TestAfterFirstFactorSecondFactor(t *testing.T) {
	e := newMFAEnv(t)
	for _, client := range []string{"web", "secure"} {
		res := e.afterFirst(t, e.accountID, client)
		if res.Step == nil || res.Step.Code != app.StepMFARequired {
			t.Fatalf("%s: result %+v", client, res)
		}
		if _, st := e.signInFlowState(t, res.Step.FlowID); st["step"] != "second_factor" {
			t.Errorf("%s: flow state %v", client, st)
		}
	}
	if n := e.sessions(t, e.accountID); n != 0 {
		t.Errorf("%d sessions before the second factor", n)
	}
}

// TestAfterFirstFactorCompletes: on an optional client an account without TOTP is signed in at
// once with amr ["pwd"].
func TestAfterFirstFactorCompletes(t *testing.T) {
	e := newMFAEnv(t)
	id := e.newAccount(t, "plain@example.org", false)
	res := e.afterFirst(t, id, "web")
	if res.Step != nil || res.Tokens == nil {
		t.Fatalf("result %+v", res)
	}
	if s := e.session(t, res.Tokens.SessionID); !slices.Equal(s.AMR, []string{"pwd"}) || s.UserAgent != "Next/1.0" {
		t.Errorf("session %+v", s)
	}
}

// TestAfterFirstFactorRefused: an account whose roles meet none of the client's answers
// ROLE_NOT_PERMITTED as a refusal, apart from any failure: no flow, no session.
func TestAfterFirstFactorRefused(t *testing.T) {
	e := newMFAEnv(t)
	id := e.newAccount(t, "plain@example.org", false)
	e.exec(t, "DELETE FROM account_roles WHERE account_id = ?", id)
	res, answer := e.afterFirstAnswer(t, id, "secure")
	checkDomainCode(t, "after first factor", answer, domain.CodeRoleNotPermitted)
	if res.Step != nil || res.Tokens != nil {
		t.Errorf("result %+v", res)
	}
	if n := e.sessions(t, id); n != 0 {
		t.Errorf("%d sessions", n)
	}
	var flows int
	if err := e.su.QueryRowContext(t.Context(), "SELECT count(*) FROM flows WHERE account_id = ? AND kind = 'sign_in'", id).Scan(&flows); err != nil {
		t.Fatal(err)
	}
	if flows != 0 {
		t.Errorf("%d sign_in flows", flows)
	}
}

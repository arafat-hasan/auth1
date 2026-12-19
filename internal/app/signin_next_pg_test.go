package app_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// afterFirst runs AfterFirstFactor for the account on client, in a transaction that locks the
// account first, as every caller does.
func (e *mfaEnv) afterFirst(t *testing.T, id uuid.UUID, client string) app.SignInResult {
	t.Helper()
	var res app.SignInResult
	e.do(t, func(ctx context.Context) error {
		a, err := e.accounts.GetForUpdate(ctx, id)
		if err != nil {
			return err
		}
		res, err = e.signIn.AfterFirstFactor(ctx, app.FirstFactorPassed{Account: a, ClientID: client,
			First: flow.FirstFactorPassword, UserAgent: "Next/1.0", IP: mfaIP})
		return err
	})
	return res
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

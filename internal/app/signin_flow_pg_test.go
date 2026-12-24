package app_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// firstFlow is a sign_in flow of id on client at first_factor, under a handle of its own.
func (e *mfaEnv) firstFlow(id uuid.UUID, client string, first flow.FirstFactor) (flow.NewFlow, flow.Secret) {
	fid := system.UUIDv7{}.New()
	handle := flow.Secret("first-" + fid.String())
	h := sha256.Sum256(handle)
	return flow.NewFlow{ID: fid, Kind: flow.KindSignIn, AccountID: id, ClientID: client, HandleHash: h[:],
		State: flow.SignInState{FirstFactor: first, Step: flow.StepFirstFactor}, ExpiresAt: e.clock.Now().Add(7 * time.Minute)}, handle
}

// afterCode opens nf and runs AfterFirstFactor with it, as the verification of a code does.
func (e *mfaEnv) afterCode(t *testing.T, nf flow.NewFlow, p app.FirstFactorPassed) (res app.SignInResult, answer, err error) {
	t.Helper()
	err = e.uow.Do(t.Context(), func(ctx context.Context) error {
		a, err := e.accounts.GetForUpdate(ctx, nf.AccountID)
		if err != nil {
			return err
		}
		if p.Account == (account.Account{}) {
			p.Account = a
		}
		if err := e.flows.Open(ctx, nf); err != nil {
			return err
		}
		f, err := e.flows.LockFlow(ctx, flow.Flow{ID: nf.ID, AccountID: nf.AccountID, HandleHash: nf.HandleHash})
		if err != nil {
			return err
		}
		p.Flow = &f
		res, answer, err = e.signIn.AfterFirstFactor(ctx, p)
		return err
	})
	return res, answer, err
}

// TestAfterFirstFactorMovesFlow: a sign-in by code continues on its own flow (TDD-03 §3.4). It
// moves to the second step under a new handle, keeping its expiry; with no second step it
// completes with the code's amr.
func TestAfterFirstFactorMovesFlow(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	plain := e.newAccount(t, "plain@example.org", false)
	for _, first := range []flow.FirstFactor{flow.FirstFactorSMS, flow.FirstFactorEmail} {
		for _, tt := range []struct {
			name   string
			id     uuid.UUID
			client string
			code   app.StepCode
			step   string
		}{
			{"totp optional", e.accountID, "web", app.StepMFARequired, "second_factor"},
			{"totp required", e.accountID, "secure", app.StepMFARequired, "second_factor"},
			{"plain required", plain, "secure", app.StepMFAEnrolmentRequired, "enrolment"},
			{"plain optional", plain, "web", "", ""},
		} {
			t.Run(string(first)+" "+tt.name, func(t *testing.T) {
				nf, handle := e.firstFlow(tt.id, tt.client, first)
				device := system.UUIDv7{}.New()
				before := e.sessions(t, tt.id)
				res, answer, err := e.afterCode(t, nf, app.FirstFactorPassed{ClientID: tt.client, First: first, DeviceID: &device, IP: mfaIP})
				if err != nil || answer != nil {
					t.Fatalf("AfterFirstFactor = %v, %v", answer, err)
				}
				if tt.code == "" {
					if res.Tokens == nil || res.Step != nil {
						t.Fatalf("result %v; want tokens", res)
					}
					if s := e.session(t, res.Tokens.SessionID); !slices.Equal(s.AMR, []string{string(first)}) || s.DeviceID == nil || *s.DeviceID != device {
						t.Errorf("session %+v; want amr [%s] and the device", s, first)
					}
					if completed, _, _, _ := e.flowState(t, nf.ID); !completed {
						t.Error("the flow is not completed")
					}
					return
				}
				if res.Step == nil || res.Step.Code != tt.code || res.Step.FlowID != nf.ID || !res.Step.ExpiresAt.Equal(nf.ExpiresAt) {
					t.Fatalf("step %+v; want %s on the same flow until %v", res.Step, tt.code, nf.ExpiresAt)
				}
				if n := e.sessions(t, tt.id); n != before {
					t.Errorf("a session before the second step (I-16)")
				}
				if _, st := e.signInFlowState(t, nf.ID); st["step"] != tt.step || st["first_factor"] != string(first) || st["device_id"] != device.String() {
					t.Errorf("state %v", st)
				}
				h := sha256.Sum256(res.Step.Handle)
				if f, err := e.flows.FindByHandle(t.Context(), h[:]); err != nil || f.ID != nf.ID {
					t.Errorf("the new handle finds %v, %v", f.ID, err)
				}
				if slices.Equal(res.Step.Handle, handle) {
					t.Error("the handle did not change")
				}
				_, err = e.flows.FindByHandle(t.Context(), nf.HandleHash)
				checkDomainCode(t, "the first step's handle", err, domain.CodeChallengeClosed)
			})
		}
	}
}

// TestAfterFirstFactorRefusesNoFlow: a code without its flow, which would stay open, is a fault.
func TestAfterFirstFactorRefusesNoFlow(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	for _, first := range []flow.FirstFactor{flow.FirstFactorSMS, flow.FirstFactorEmail} {
		err := e.uow.Do(t.Context(), func(ctx context.Context) error {
			a, err := e.accounts.GetForUpdate(ctx, e.accountID)
			if err != nil {
				return err
			}
			_, _, err = e.signIn.AfterFirstFactor(ctx, app.FirstFactorPassed{Account: a, ClientID: "web", First: first, IP: mfaIP})
			return err
		})
		if !errors.Is(err, app.ErrCompletionMismatch) {
			t.Errorf("%s: %v; want ErrCompletionMismatch", first, err)
		}
	}
}

// TestAfterFirstFactorRefusesFlow: a flow that is not the account's sign_in on the client at
// first_factor, by the factor passed, is a fault in the caller, and nothing is written.
func TestAfterFirstFactorRefusesFlow(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	for name, edit := range map[string]func(nf *flow.NewFlow, p *app.FirstFactorPassed){
		"another account": func(_ *flow.NewFlow, p *app.FirstFactorPassed) {
			other := e.newAccount(t, "plain@example.org", false)
			a, err := e.repo.Get(t.Context(), other)
			if err != nil {
				t.Fatal(err)
			}
			p.Account = a
		},
		"another client": func(_ *flow.NewFlow, p *app.FirstFactorPassed) { p.ClientID = "secure" },
		"another kind": func(nf *flow.NewFlow, _ *app.FirstFactorPassed) {
			nf.Kind, nf.State = flow.KindPhoneChange, flow.PhoneChangeState{}
		},
		"another step": func(nf *flow.NewFlow, _ *app.FirstFactorPassed) {
			nf.State = flow.SignInState{FirstFactor: flow.FirstFactorSMS, Step: flow.StepSecondFactor}
		},
		"another factor": func(_ *flow.NewFlow, p *app.FirstFactorPassed) { p.First = flow.FirstFactorEmail },
	} {
		nf, _ := e.firstFlow(e.accountID, "web", flow.FirstFactorSMS)
		p := app.FirstFactorPassed{ClientID: "web", First: flow.FirstFactorSMS, IP: mfaIP}
		edit(&nf, &p)
		before := tables(t, e.su)
		if _, answer, err := e.afterCode(t, nf, p); !errors.Is(err, app.ErrCompletionMismatch) || answer != nil {
			t.Errorf("%s: AfterFirstFactor = %v, %v; want ErrCompletionMismatch", name, answer, err)
		}
		if after := tables(t, e.su); after["flows"] != before["flows"] || after["sessions"] != before["sessions"] {
			t.Errorf("%s: the refusal wrote", name)
		}
	}
}

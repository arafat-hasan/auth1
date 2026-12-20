package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

const resetCodeType = "auth.password_reset_code"

// TestStartProof checks the proof start chooses (TDD-02 §6 step 2, SDD D-10): totp for a
// confirmed TOTP factor; otherwise sms, sending the step-up code, when recovery.sms_step_up is on
// and the account has a verified phone; otherwise none.
func TestStartProof(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		stepUp  bool
		setup   func(t *testing.T, e *recoveryEnv) string // returns the email to reset
		want    flow.Proof
		masked  string
		smsSent int
	}{
		{"confirmed TOTP", true, func(t *testing.T, e *recoveryEnv) string {
			e.addPhone(t, e.accountID, recoveryPhone, true)
			return mfaEmail
		}, flow.ProofTOTP, "", 0},
		{"unconfirmed TOTP, no phone", true, func(t *testing.T, e *recoveryEnv) string {
			id := e.newAccount(t, "plain@example.org", false)
			if ok, err := e.repo.StartTOTP(t.Context(), id, mfaSecret); err != nil || !ok {
				t.Fatalf("StartTOTP = %v, %v", ok, err)
			}
			return "plain@example.org"
		}, flow.ProofNone, "", 0},
		{"step-up on, verified phone", true, func(t *testing.T, e *recoveryEnv) string {
			e.addPhone(t, e.newAccount(t, "plain@example.org", false), recoveryPhone, true)
			return "plain@example.org"
		}, flow.ProofSMS, "••••••••0100", 1},
		{"step-up off, verified phone", false, func(t *testing.T, e *recoveryEnv) string {
			e.addPhone(t, e.newAccount(t, "plain@example.org", false), recoveryPhone, true)
			return "plain@example.org"
		}, flow.ProofNone, "", 0},
		{"step-up on, unverified phone", true, func(t *testing.T, e *recoveryEnv) string {
			e.addPhone(t, e.newAccount(t, "plain@example.org", false), recoveryPhone, false)
			return "plain@example.org"
		}, flow.ProofNone, "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var opts []recoveryOption
			if tt.stepUp {
				opts = append(opts, withStepUp)
			}
			e := newRecoveryEnv(t, opts...)
			email := tt.setup(t, e)
			got, err := e.start(t, e.link(t, email))
			if err != nil {
				t.Fatal(err)
			}
			if got.Proof != tt.want || got.MaskedPhone != tt.masked || got.FlowID.String() == "" {
				t.Errorf("Start = %+v, want proof %s, masked %q", got, tt.want, tt.masked)
			}
			var state string
			if err := e.su.QueryRowContext(t.Context(), "SELECT state::text FROM flows WHERE id = ?", got.FlowID).Scan(&state); err != nil {
				t.Fatal(err)
			}
			if want := `{"proof": "` + string(tt.want) + `", "started": true}`; state != want {
				t.Errorf("state = %s, want %s", state, want)
			}
			if n := len(e.deliveries(t, resetCodeType)); n != tt.smsSent {
				t.Errorf("%d step-up codes written, want %d", n, tt.smsSent)
			}
		})
	}
}

// TestStartRepeatNoResend checks that opening the link again (a page reload) answers the same
// and sends no second code while the step-up challenge is open.
func TestStartRepeatNoResend(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t, withStepUp)
	e.addPhone(t, e.newAccount(t, "plain@example.org", false), recoveryPhone, true)
	token := e.link(t, "plain@example.org")
	first, err := e.start(t, token)
	if err != nil {
		t.Fatal(err)
	}
	second, err := e.start(t, token)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Errorf("second start = %+v, want %+v", second, first)
	}
	if n := len(e.deliveries(t, resetCodeType)); n != 1 {
		t.Errorf("%d step-up codes written, want 1", n)
	}
}

// TestStartStepUpRefusedRollsBack checks that a step-up send the per-address limits refuse (L-7)
// answers the refusal and opens no challenge.
func TestStartStepUpRefusedRollsBack(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t, withStepUp)
	e.addPhone(t, e.newAccount(t, "plain@example.org", false), recoveryPhone, true)
	token := e.link(t, "plain@example.org")
	if _, err := e.start(t, token); err != nil {
		t.Fatal(err)
	}
	// The code expires; a new one would be sent within the short window.
	e.exec(t, "UPDATE challenges SET closed_at = now(), secret = NULL WHERE purpose = 'reset_step_up'")
	_, err := e.start(t, token)
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != domain.CodeResendTooSoon {
		t.Fatalf("Start = %v, want RESEND_TOO_SOON", err)
	}
	var n int
	if err := e.su.QueryRowContext(t.Context(), "SELECT count(*) FROM challenges WHERE purpose = 'reset_step_up'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("%d step-up challenges, want 1", n)
	}
}

// TestStartMisses checks I-20: every token that does not open an open reset of an account that
// may reset answers the same CHALLENGE_CLOSED.
func TestStartMisses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		token func(t *testing.T, e *recoveryEnv) flow.Secret
	}{
		{"garbage", func(*testing.T, *recoveryEnv) flow.Secret {
			return flow.Secret("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
		}},
		{"a verification link", func(t *testing.T, e *recoveryEnv) flow.Secret {
			return e.verificationLink(t)
		}},
		{"a completed flow", func(t *testing.T, e *recoveryEnv) flow.Secret {
			token := e.link(t, mfaEmail)
			e.exec(t, "UPDATE flows SET completed_at = now() WHERE kind = 'password_reset'")
			return token
		}},
		{"an expired flow", func(t *testing.T, e *recoveryEnv) flow.Secret {
			token := e.link(t, mfaEmail)
			e.exec(t, "UPDATE flows SET expires_at = now() - interval '1 second' WHERE kind = 'password_reset'")
			return token
		}},
		{"a deleted account", func(t *testing.T, e *recoveryEnv) flow.Secret {
			token := e.link(t, mfaEmail)
			e.setStatus(t, e.accountID, account.StatusDeleted)
			return token
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newRecoveryEnv(t)
			_, err := e.start(t, tt.token(t, e))
			var de *domain.Error
			if !errors.As(err, &de) || de.Code != domain.CodeChallengeClosed {
				t.Fatalf("Start = %v, want CHALLENGE_CLOSED", err)
			}
		})
	}
}

// TestStartRetiredIdentifier checks that a link sent to an address the account no longer holds
// opens nothing (an email change since the request).
func TestStartRetiredIdentifier(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	token := e.link(t, mfaEmail)
	e.exec(t, "UPDATE identifiers SET retired_at = now() WHERE account_id = ? AND type = 'email'", e.accountID)
	_, err := e.start(t, token)
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != domain.CodeChallengeClosed {
		t.Fatalf("Start = %v, want CHALLENGE_CLOSED", err)
	}
}

// TestStartCountsVerifyIP checks that start counts against L-12 before anything else.
func TestStartCountsVerifyIP(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	if _, err := e.start(t, e.link(t, mfaEmail)); err != nil {
		t.Fatal(err)
	}
	if n := e.limiter.Hits(app.RuleVerifyIP, app.IPKey(mfaIP)); n != 1 {
		t.Errorf("L-12 hits = %d, want 1", n)
	}
}

// verificationLink opens a registration verification link on the account's email and returns its
// token: a link token of another purpose.
func (e *recoveryEnv) verificationLink(t *testing.T) flow.Secret {
	t.Helper()
	var token flow.Secret
	e.do(t, func(ctx context.Context) error {
		if _, err := e.repo.GetForUpdate(ctx, e.accountID); err != nil {
			return err
		}
		f := flow.NewFlow{ID: e.deps.IDs.New(), Kind: flow.KindRegistration, AccountID: e.accountID, ClientID: "web",
			HandleHash: []byte("registration handle hash 32 bytes"), State: flow.RegistrationState{PendingTypes: []string{"email"}},
			ExpiresAt: e.clock.Now().Add(recoveryTTL)}
		if err := e.flows.Open(ctx, f); err != nil {
			return err
		}
		ids, err := e.repo.Identifiers(ctx, e.accountID)
		if err != nil {
			return err
		}
		ch, err := e.deps.Challenges.OpenVerification(ctx, f.ID, ids[0], flow.MethodEmailLink)
		if err != nil {
			return err
		}
		token, err = e.flows.ChallengeSecret(ctx, ch.ID)
		return err
	})
	return token
}

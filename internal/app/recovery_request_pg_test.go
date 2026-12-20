package app_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

const resetLinkType = "auth.password_reset_link"

// TestRequestSends checks TDD-02 §6 step 1: an active, suspended or banned account with the value
// verified gets one reset_link challenge sent, in a password_reset flow not yet started.
func TestRequestSends(t *testing.T) {
	t.Parallel()
	for _, status := range []account.Status{account.StatusActive, account.StatusSuspended, account.StatusBanned} {
		t.Run(string(status), func(t *testing.T) {
			t.Parallel()
			e := newRecoveryEnv(t)
			e.setStatus(t, e.accountID, status)
			if err := e.request(t, "MFA@example.org"); err != nil {
				t.Fatal(err)
			}
			if got := e.resetFlows(t, e.accountID); !slices.Equal(got, []bool{true}) {
				t.Fatalf("reset flows (open) = %v, want one open", got)
			}
			var state string
			if err := e.su.QueryRowContext(t.Context(),
				"SELECT state::text FROM flows WHERE account_id = ? AND kind = 'password_reset'", e.accountID).Scan(&state); err != nil {
				t.Fatal(err)
			}
			if state != `{"started": false}` {
				t.Errorf("state = %s, want not started", state)
			}
			reqs := e.deliveries(t, resetLinkType)
			if len(reqs) != 1 {
				t.Fatalf("%d reset links written, want 1", len(reqs))
			}
			if len(e.linkToken(t, reqs[0])) != 43 {
				t.Error("the link challenge holds no token")
			}
		})
	}
}

// TestRequestSilent checks that the request answers the same, and writes nothing, for every value
// that is not a verified identifier of an account that may reset (TDD-02 §6, SDD §8.1).
func TestRequestSilent(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setup func(t *testing.T, e *recoveryEnv)
		value string
	}{
		{"pending", func(t *testing.T, e *recoveryEnv) {
			e.exec(t, "UPDATE accounts SET status = 'pending' WHERE id = ?", e.accountID)
		}, mfaEmail},
		{"deleted", func(t *testing.T, e *recoveryEnv) {
			e.exec(t, "UPDATE accounts SET status = 'deleted' WHERE id = ?", e.accountID)
		}, mfaEmail},
		{"unknown value", func(*testing.T, *recoveryEnv) {}, "nobody@example.org"},
		{"unverified value", func(t *testing.T, e *recoveryEnv) {
			e.exec(t, "UPDATE identifiers SET verified_at = NULL WHERE account_id = ?", e.accountID)
		}, mfaEmail},
		{"not an email", func(*testing.T, *recoveryEnv) {}, "not an address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newRecoveryEnv(t)
			tt.setup(t, e)
			if err := e.request(t, tt.value); err != nil {
				t.Fatalf("Request = %v, want nil", err)
			}
			if got := e.resetFlows(t, e.accountID); len(got) != 0 {
				t.Errorf("reset flows = %v, want none", got)
			}
			if got := e.deliveries(t, resetLinkType); len(got) != 0 {
				t.Errorf("%d reset links written, want none", len(got))
			}
		})
	}
}

// TestRequestAccountLimit checks L-6 (TDD-07 §2): three links an hour per account; a fourth
// request answers the same, opens no flow and sends nothing, so the third link still works; once
// the earlier flows are older than the window, a request sends again.
func TestRequestAccountLimit(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	for i := range 4 {
		// Past the per-address short window (L-7), which counts on the database's clock.
		e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '2 minutes'")
		if err := e.request(t, mfaEmail); err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
	}
	if got := e.resetFlows(t, e.accountID); !slices.Equal(got, []bool{false, false, true}) {
		t.Fatalf("reset flows (open) = %v, want three, the last open", got)
	}
	if got := e.deliveries(t, resetLinkType); len(got) != 3 {
		t.Fatalf("%d reset links written, want 3", len(got))
	}
	e.exec(t, "UPDATE flows SET created_at = created_at - interval '61 minutes' WHERE account_id = ?", e.accountID)
	e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '61 minutes'")
	if err := e.request(t, mfaEmail); err != nil {
		t.Fatal(err)
	}
	if got := e.deliveries(t, resetLinkType); len(got) != 4 {
		t.Errorf("%d reset links written after the window, want 4", len(got))
	}
}

// TestRequestSendRefusedKeepsPreviousLink checks that a send the per-address limits refuse (L-7)
// opens nothing: the request answers the same and the previous link stays open.
func TestRequestSendRefusedKeepsPreviousLink(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	if err := e.request(t, mfaEmail); err != nil {
		t.Fatal(err)
	}
	if err := e.request(t, mfaEmail); err != nil { // within the short window
		t.Fatalf("Request = %v, want nil", err)
	}
	if got := e.resetFlows(t, e.accountID); !slices.Equal(got, []bool{true}) {
		t.Errorf("reset flows (open) = %v, want the first still open and no second", got)
	}
	if got := e.deliveries(t, resetLinkType); len(got) != 1 {
		t.Errorf("%d reset links written, want 1", len(got))
	}
}

// TestRequestPerIPSilent checks L-5 and L-8: a request over either per-IP window answers the same
// and writes nothing.
func TestRequestPerIPSilent(t *testing.T) {
	t.Parallel()
	for _, rule := range []app.Rule{app.RuleResetIP, app.RuleSendIP} {
		t.Run(string(rule), func(t *testing.T) {
			t.Parallel()
			e := newRecoveryEnv(t, func(_ *app.RecoveryOptions, rules map[app.Rule]app.RateLimit) {
				rules[rule] = app.RateLimit{Limit: 1, Window: time.Hour}
			})
			if _, err := e.limiter.Hit(t.Context(), rule, app.IPKey(mfaIP), app.RateLimit{Limit: 1, Window: time.Hour}); err != nil {
				t.Fatal(err)
			}
			if err := e.request(t, mfaEmail); err != nil {
				t.Fatalf("Request = %v, want nil", err)
			}
			if got := e.resetFlows(t, e.accountID); len(got) != 0 {
				t.Errorf("reset flows = %v, want none", got)
			}
		})
	}
}

// TestRequestUnknownClient checks that an unknown client is a validation failure: the link would
// have no base URL.
func TestRequestUnknownClient(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	err := e.rec.Request(t.Context(), app.RequestReset{ClientID: "nope", Value: mfaEmail, IP: mfaIP})
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != domain.CodeValidationFailed {
		t.Fatalf("Request = %v, want VALIDATION_FAILED", err)
	}
}

// TestRequestMissTakesAddressLock checks that a value matching no account still takes the
// per-address lock (TDD-07 §5), as a hit does: with the lock held elsewhere, the request waits
// for it.
func TestRequestMissTakesAddressLock(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	const value = "nobody@example.org"
	bidx, err := e.bidx.Compute("email", []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := e.su.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(),
		"SELECT pg_advisory_xact_lock(hashtextextended(encode(?::bytea, 'hex'), 0))", bidx); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- e.request(t, value) }()
	select {
	case err := <-done:
		_ = tx.Rollback()
		t.Fatalf("Request returned %v while the address lock was held", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestNewRecoveryRefuses checks the constructor's refusals.
func TestNewRecoveryRefuses(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	tests := map[string]func(d *app.RecoveryDeps, o *app.RecoveryOptions){
		"missing flows":      func(d *app.RecoveryDeps, _ *app.RecoveryOptions) { d.Flows = nil },
		"missing factors":    func(d *app.RecoveryDeps, _ *app.RecoveryOptions) { d.Factors = nil },
		"zero lifetime":      func(_ *app.RecoveryDeps, o *app.RecoveryOptions) { o.FlowTTL = 0 },
		"zero limit":         func(_ *app.RecoveryDeps, o *app.RecoveryOptions) { o.AccountLimit.Limit = 0 },
		"zero limit window":  func(_ *app.RecoveryDeps, o *app.RecoveryOptions) { o.AccountLimit.Window = 0 },
		"no via":             func(_ *app.RecoveryDeps, o *app.RecoveryOptions) { o.Via = "" },
		"unknown via":        func(_ *app.RecoveryDeps, o *app.RecoveryOptions) { o.Via = "fax" },
		"via not email":      func(_ *app.RecoveryDeps, o *app.RecoveryOptions) { o.Via = "phone" },
		"link outlives flow": func(_ *app.RecoveryDeps, o *app.RecoveryOptions) { o.FlowTTL = 2 * recoveryTTL },
	}
	for name, change := range tests {
		d, o := e.deps, e.opts
		change(&d, &o)
		if _, err := app.NewRecovery(d, o); err == nil {
			t.Errorf("%s: NewRecovery = nil error", name)
		}
	}
}

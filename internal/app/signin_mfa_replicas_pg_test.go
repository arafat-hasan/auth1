package app_test

import (
	"sync"
	"testing"
	"time"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/mfa"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
)

// replica is the sign-in on e's database with a clock of its own.
func (e *mfaEnv) replica(t *testing.T, clock *fakes.Clock) *app.SignIn {
	t.Helper()
	sd := e.sfDeps
	sd.Clock = clock
	factors, err := app.NewSecondFactor(sd, e.sfOpts)
	if err != nil {
		t.Fatal(err)
	}
	d := e.deps
	d.Clock, d.Factors = clock, factors
	s, err := app.NewSignIn(d, e.opts)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestSignInSecondFactorReplicas is R-3: two replicas whose clocks are 29 s behind and 29 s ahead
// of a step boundary each accept a valid code within skew_steps (1), and the same code sent to
// both at once, on two flows, is accepted exactly once (I-19).
func TestSignInSecondFactorReplicas(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	boundary := e.clock.Now().Truncate(30 * time.Second).Add(30 * time.Second)
	s := mfa.Step(boundary)
	behind, ahead := fakes.NewClock(boundary.Add(-29*time.Second)), fakes.NewClock(boundary.Add(29*time.Second))
	replicas := []*app.SignIn{e.replica(t, behind), e.replica(t, ahead)}
	second := func(r *app.SignIn, handle []byte, code []byte) error {
		_, err := r.SecondFactor(t.Context(), app.SignInSecondFactor{Handle: handle,
			Value: app.SecondFactorValue{TOTP: code}, IP: mfaIP})
		return err
	}

	// The code of step s on the replica behind (its step s−1); the code of s+1 on the one ahead
	// (its step s).
	if err := second(replicas[0], e.password(t, "web", "").Handle, totpAt(s)); err != nil {
		t.Errorf("behind, step s: %v", err)
	}
	if err := second(replicas[1], e.password(t, "web", "").Handle, totpAt(s+1)); err != nil {
		t.Errorf("ahead, step s+1: %v", err)
	}

	// A minute on, both accept the code of s+3; sent to both at once, it passes once.
	behind.Advance(time.Minute)
	ahead.Advance(time.Minute)
	code := totpAt(s + 3)
	handles := [][]byte{e.password(t, "web", "").Handle, e.password(t, "web", "").Handle}
	var (
		wg   sync.WaitGroup
		errs [2]error
	)
	for i := range replicas {
		wg.Go(func() { errs[i] = second(replicas[i], handles[i], code) })
	}
	wg.Wait()
	passed := 0
	for i, err := range errs {
		switch {
		case err == nil:
			passed++
		case !hasDomainCode(err, domain.CodeCodeInvalid):
			t.Errorf("replica %d: %v", i, err)
		}
	}
	if passed != 1 {
		t.Errorf("the code passed %d times, want 1: %v", passed, errs)
	}
}

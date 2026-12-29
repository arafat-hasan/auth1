package app_test

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
)

// fakeMAC is a MAC the checks that touch no store never call.
type fakeMAC struct{}

func (fakeMAC) OTP(uuid.UUID, []byte) []byte          { return nil }
func (fakeMAC) RecoveryCode(uuid.UUID, []byte) []byte { return nil }

// secondFactorDeps are dependencies enough for the checks that touch no store.
func secondFactorDeps(clock app.Clock) app.SecondFactorDeps {
	return app.SecondFactorDeps{UnitOfWork: &fakeUoW{}, Accounts: &signAccounts{}, Flows: &signFlows{},
		MAC: fakeMAC{}, Notices: &app.Notices{}, Metrics: fakes.NewMetrics(), Clock: clock}
}

var secondFactorOpts = app.SecondFactorOptions{SkewSteps: 1, AttemptsPerFlow: 5,
	Limit: account.FactorLimit{Limit: 10, Window: time.Hour}}

func TestNewSecondFactorRefuses(t *testing.T) {
	t.Parallel()
	d := secondFactorDeps(fakes.NewClock(now))
	d.MAC, d.Notices = nil, nil
	if _, err := app.NewSecondFactor(d, secondFactorOpts); err == nil || !strings.Contains(err.Error(), "MAC, Notices") {
		t.Errorf("missing MAC and Notices: %v", err)
	}
	for name, o := range map[string]func(*app.SecondFactorOptions){
		"negative skew":  func(o *app.SecondFactorOptions) { o.SkewSteps = -1 },
		"no attempts":    func(o *app.SecondFactorOptions) { o.AttemptsPerFlow = 0 },
		"no limit":       func(o *app.SecondFactorOptions) { o.Limit.Limit = 0 },
		"no window":      func(o *app.SecondFactorOptions) { o.Limit.Window = 0 },
		"too large skew": func(o *app.SecondFactorOptions) { o.SkewSteps = 3 },
	} {
		opts := secondFactorOpts
		o(&opts)
		if _, err := app.NewSecondFactor(secondFactorDeps(fakes.NewClock(now)), opts); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestSecondFactorLimited checks L-11's check: refused at the limit while the window runs, with
// the rest of the window as Retry-After; allowed below the limit or once the window has ended.
func TestSecondFactorLimited(t *testing.T) {
	t.Parallel()
	clock := fakes.NewClock(now)
	f, err := app.NewSecondFactor(secondFactorDeps(clock), secondFactorOpts)
	if err != nil {
		t.Fatal(err)
	}
	at := func(n int, ago time.Duration) account.Account {
		since := now.Add(-ago)
		return account.Account{FactorFailures: n, FactorFailuresSince: &since}
	}
	err = f.Limited(at(10, 10*time.Minute+500*time.Millisecond))
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != domain.CodeRateLimited || de.RetryAfter != 50*time.Minute {
		t.Errorf("at the limit: %v, want RATE_LIMITED after 50m", err)
	}
	if err := f.Limited(at(9, time.Minute)); err != nil {
		t.Errorf("below the limit: %v", err)
	}
	if err := f.Limited(at(12, time.Hour)); err != nil {
		t.Errorf("after the window: %v", err)
	}
	if err := f.Limited(account.Account{}); err != nil {
		t.Errorf("no failures: %v", err)
	}
}

// TestSecondFactorAnswerRetryAfter: a failure that takes the account past L-11 is RATE_LIMITED
// for the rest of the window it counted in, as Limited answers, and for the whole window only
// when the window's start is unknown; with a flow or without one.
func TestSecondFactorAnswerRetryAfter(t *testing.T) {
	t.Parallel()
	f, err := app.NewSecondFactor(secondFactorDeps(fakes.NewClock(now)), secondFactorOpts)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		since time.Time
		want  time.Duration
	}{
		"window 50m old": {now.Add(-50*time.Minute - 500*time.Millisecond), 10 * time.Minute},
		"start unknown":  {time.Time{}, time.Hour},
		"start ahead":    {now.Add(time.Minute), time.Hour},
	} {
		for _, inFlow := range []bool{true, false} {
			err := f.Answer(app.FactorFailure{Count: 11, Attempts: 1, Since: c.since}, inFlow)
			var de *domain.Error
			if !errors.As(err, &de) || de.Code != domain.CodeRateLimited {
				t.Errorf("%s, in a flow %t: %v, want RATE_LIMITED", name, inFlow, err)
			} else if de.RetryAfter != c.want {
				t.Errorf("%s, in a flow %t: retry after %v, want %v", name, inFlow, de.RetryAfter, c.want)
			}
		}
	}
}

// TestSecondFactorValueRedacted: a value never prints or logs its codes.
func TestSecondFactorValueRedacted(t *testing.T) {
	t.Parallel()
	v := app.SecondFactorValue{TOTP: flow.Secret("123456"), RecoveryCode: flow.Secret("ABCDE-FGHJK")}
	var b strings.Builder
	slog.New(slog.NewTextHandler(&b, nil)).Info("x", "v", v)
	for _, s := range []string{fmt.Sprint(v), fmt.Sprintf("%#v", v), fmt.Sprintf("%+v", v), b.String()} {
		if strings.Contains(s, "123456") || strings.Contains(s, "ABCDE") {
			t.Errorf("value shows a code: %s", s)
		}
	}
}

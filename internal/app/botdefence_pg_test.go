package app_test

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
)

// botStep is a step that bot defence guards.
type botStep struct {
	name   string
	want   app.BotCheck
	audit  string
	bots   *fakes.BotDefence
	env    *mfaEnv
	limit  func(rule app.Rule) // uses up the rule for mfaIP
	last   app.Rule            // the per-IP limit checked just before
	values []string            // of accounts, and of none
	do     func(value string) error
}

// TestBotDefence (TDD-07 §9): the start of a registration, a resume, a reset request and a request
// for a sign-in code ask bot defence, without the identifier. A refusal is the same RATE_LIMITED
// whoever the value belongs to, comes before any lookup and the SMS budget, writes nothing and is
// audited. A request past a per-IP limit does not ask: the call may cost money.
func TestBotDefence(t *testing.T) {
	t.Parallel()
	steps := func(t *testing.T) []botStep {
		otp, reg, rec := newOTPEnv(t), newIdentifierEnv(t), newRecoveryEnv(t)
		reg.registerPhone(t, "one@example.net", newPhone)
		bots := []*fakes.BotDefence{{}, {}, {}}
		var err error
		otp.deps.Bots = bots[0]
		otp.rebuild(t)
		reg.regDeps.Bots = bots[1]
		if reg.reg, err = app.NewRegistration(reg.regDeps, reg.regOpts); err != nil {
			t.Fatal(err)
		}
		rec.deps.Bots = bots[2]
		if rec.rec, err = app.NewRecovery(rec.deps, rec.opts); err != nil {
			t.Fatal(err)
		}
		use := func(l *fakes.RateLimiter) func(app.Rule) {
			return func(rule app.Rule) {
				for {
					if d, err := l.Hit(t.Context(), rule, app.IPKey(mfaIP), app.RateLimit{Limit: 1000, Window: time.Hour}); err != nil || !d.Allowed {
						return
					}
				}
			}
		}
		return []botStep{
			{"sign-in code", app.BotCheck{Action: app.BotSignInCode, ClientID: "sms-optional", Origin: smsOrigin, IP: mfaIP}, otpRequested,
				bots[0], otp.mfaEnv, use(otp.limiter), app.RuleSendIP, []string{plainPhone, unknownPhone, "not a number"}, func(v string) error {
					cmd := ask("sms-optional", v)
					cmd.Origin = smsOrigin
					_, err := otp.signIn.RequestOTP(t.Context(), cmd)
					return err
				}},
			{"registration", app.BotCheck{Action: app.BotRegistration, ClientID: "web", Origin: webOrigin, IP: mfaIP}, "registration.start",
				bots[1], reg.mfaEnv, use(reg.limiter), app.RuleRegistrationIP, []string{enrolEmail, "new@example.net", "not an email"}, func(v string) error {
					cmd := registerWith(v, "")
					cmd.Origin = webOrigin
					_, err := reg.reg.Start(t.Context(), cmd)
					return err
				}},
			{"resume", app.BotCheck{Action: app.BotResume, ClientID: "web", Origin: webOrigin, IP: mfaIP}, "registration.resume_request",
				bots[1], reg.mfaEnv, use(reg.limiter), app.RuleSendIP, []string{newPhone, unknownPhone, "not a number"}, func(v string) error {
					return reg.reg.RequestResume(t.Context(), app.RequestResume{ClientID: "web", IdentifierType: "phone", Value: v,
						Origin: webOrigin, IP: mfaIP})
				}},
			{"password reset", app.BotCheck{Action: app.BotPasswordReset, ClientID: "web", Origin: webOrigin, IP: mfaIP}, "password_reset.request",
				bots[2], rec.mfaEnv, use(rec.limiter), app.RuleSendIP, []string{mfaEmail, "nobody@example.net", "not an email"}, func(v string) error {
					return rec.rec.Request(t.Context(), app.RequestReset{ClientID: "web", Value: v, Origin: webOrigin, IP: mfaIP})
				}},
		}
	}
	all := steps(t)
	for _, s := range all {
		s.bots.Refuse(true)
		s.env.leaveSMS(t, 0) // the refusal comes before the budget's
		before, asked := tables(t, s.env.su), len(s.bots.Checks())
		for _, v := range s.values {
			err := s.do(v)
			var de *domain.Error
			if !errors.As(err, &de) || de.Code != domain.CodeRateLimited || de.RetryAfter <= 0 {
				t.Errorf("%s of a refused request = %v; want RATE_LIMITED with a retry time", s.name, err)
			}
		}
		if diff := cmp.Diff(before, tables(t, s.env.su)); diff != "" {
			t.Errorf("%s: a refused request changed the tables:\n%s", s.name, diff)
		}
		checks := s.bots.Checks()[asked:]
		if diff := cmp.Diff([]app.BotCheck{s.want, s.want, s.want}, checks, cmpopts.EquateComparable(netip.Addr{})); diff != "" {
			t.Errorf("%s asked (-want +got):\n%s", s.name, diff)
		}
		refused := 0
		for _, a := range s.env.audits(t, s.audit) {
			if a["outcome"] == "failure" && a["code"] == "RATE_LIMITED" {
				refused++
			}
		}
		if refused != len(s.values) {
			t.Errorf("%s: %d refusals audited; want %d", s.name, refused, len(s.values))
		}
		s.bots.Refuse(false)
		s.env.leaveSMS(t, 1)
		if err := s.do(s.values[1]); err != nil {
			t.Errorf("%s of an allowed request: %v", s.name, err)
		}
	}
	for _, s := range all {
		s.limit(s.last)
		asked := len(s.bots.Checks())
		_ = s.do(s.values[0]) // refused, or silent
		if n := len(s.bots.Checks()); n != asked {
			t.Errorf("%s past %v asked bot defence", s.name, s.last)
		}
	}
}

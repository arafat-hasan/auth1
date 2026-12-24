package app_test

import (
	"maps"
	"testing"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// The code sign-in tests run on the identifier-change environment: accountID holds mfaEmail and a
// TOTP factor, plainID enrolEmail and none; each gets a verified phone. Email (verified by link) and
// phone are sign-in types. The clients are named <channel>-<mfa>; sms-optional alone has an origin.

const (
	otpRequested = "sign_in.otp_request"
	otpVerified  = "sign_in.otp"

	mfaPhone     = "+447400900111"
	plainPhone   = "+447400900222"
	unknownPhone = "+447400900999" // no account's
	smsOrigin    = "https://sms.example.com"
)

type otpEnv struct{ *identifierEnv }

func newOTPEnv(t *testing.T, opts ...identifierOption) *otpEnv {
	t.Helper()
	e := &otpEnv{newIdentifierEnv(t, opts...)}
	e.givePhone(t, e.accountID, mfaPhone)
	e.givePhone(t, e.plainID, plainPhone)
	registry, err := identifier.NewRegistry(identifier.Builtin(), map[string]identifier.Policy{
		"email": {Verify: flow.MethodEmailLink, SignIn: true},
		"phone": {Verify: flow.MethodSMSOTP, SignIn: true, CallingCodes: []string{"44"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.deps.Registry = registry
	e.opts.Clients, e.opts.Origins = maps.Clone(e.opts.Clients), maps.Clone(e.opts.Origins)
	for _, ch := range []message.Channel{message.SMS, message.Email} {
		for _, mfa := range []string{"optional", "required"} {
			id := string(ch) + "-" + mfa
			e.opts.Clients[id] = app.SignInClient{ID: id, Audience: "https://" + id + ".example.com",
				AllowedRoles: []string{"member"}, Password: true, OTP: ch, MFARequired: mfa == "required"}
		}
	}
	e.opts.Clients["sms-native"] = app.SignInClient{ID: "sms-native", Audience: "https://native.example.com",
		AllowedRoles: []string{"member"}, Password: true, OTP: message.SMS, BodyTransport: true}
	e.opts.Origins["sms-optional"] = []string{smsOrigin}
	e.rebuild(t)
	return e
}

// rebuild makes the use cases again after a change to e.deps or e.opts.
func (e *otpEnv) rebuild(t *testing.T) {
	t.Helper()
	var err error
	if e.signIn, err = app.NewSignIn(e.deps, e.opts); err != nil {
		t.Fatal(err)
	}
	e.enrolDep.SignIn = e.signIn
	if e.enrol, err = app.NewEnrolment(e.enrolDep, e.enrolOpt); err != nil {
		t.Fatal(err)
	}
}

// ask is a request for a code to the phone value on client.
func ask(client, value string) app.RequestSignInOTP {
	return app.RequestSignInOTP{ClientID: client, Type: "phone", Value: value, IP: mfaIP}
}

// askEmail is ask for an email.
func askEmail(client, value string) app.RequestSignInOTP {
	return app.RequestSignInOTP{ClientID: client, Type: "email", Value: value, IP: mfaIP}
}

// code is a sent code: what the caller got, the flow and the code the person received.
type code struct {
	app.OTPStarted
	flowID uuid.UUID
	code   flow.Secret
}

// sent requests a code, which must be sent.
func (e *otpEnv) sent(t *testing.T, cmd app.RequestSignInOTP) code {
	t.Helper()
	before := len(e.codes(t))
	s, err := e.signIn.RequestOTP(t.Context(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(e.codes(t)); n != before+1 {
		t.Fatalf("%d codes sent; want one more than %d", n, before)
	}
	c := code{OTPStarted: s}
	if err := e.su.QueryRowContext(t.Context(), "SELECT id FROM flows WHERE kind = 'sign_in' ORDER BY created_at DESC, id DESC LIMIT 1").Scan(&c.flowID); err != nil {
		t.Fatal(err)
	}
	c.code = e.secret(t, c.flowID, flow.PurposeSignIn)
	return c
}

// codes returns the recipients of the sign-in codes sent, oldest first.
func (e *otpEnv) codes(t *testing.T) []string {
	t.Helper()
	var out []string
	if err := e.su.NewRaw(`SELECT body->>'channel' || ' ' || (body->>'recipient') FROM outbox
		WHERE destination = 'delivery' AND body->>'type' = 'auth.sign_in_code' ORDER BY id`).Scan(t.Context(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// pastShortWindow moves every send out of the per-address minute (L-7).
func (e *otpEnv) pastShortWindow(t *testing.T) {
	t.Helper()
	e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '2 minutes'")
}

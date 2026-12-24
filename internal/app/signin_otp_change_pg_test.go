package app_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// signIns opens a sign-in of plainID and one of accountID at each step after a code: the code
// unused, and waiting at the second step.
func (e *otpEnv) signIns(t *testing.T) (mine, theirs []code, enrolling app.SignInStep) {
	t.Helper()
	unused := e.sent(t, ask("sms-optional", plainPhone))
	e.pastShortWindow(t)
	waiting := e.sent(t, ask("sms-required", plainPhone))
	enrolling = *e.passes(t, waiting).Step
	other := e.sent(t, ask("sms-optional", mfaPhone))
	e.passes(t, other)
	return []code{unused, waiting}, []code{other}, enrolling
}

func (e *otpEnv) wantEnds(t *testing.T, cs []code, want string) {
	t.Helper()
	for i, c := range cs {
		if end := e.flowEnd(t, c.flowID); end != want {
			t.Errorf("sign-in %d is %s; want %s", i, end, want)
		}
	}
}

// TestPhoneChangeEndsSignIns: whoever holds the replaced number passed its code on a client that
// requires MFA; once the owner has changed the phone they can neither enrol a factor nor sign in
// (SDD D-11). Other accounts' sign-ins go on.
func TestPhoneChangeEndsSignIns(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	mine, theirs, enrolling := e.signIns(t)
	f := e.startPhone(t, e.plainID)
	e.wantEnds(t, mine, "open") // only the change applying ends them
	if err := e.verifyPhone(t, f, e.phoneCode(t, f)); err != nil {
		t.Fatal(err)
	}
	e.wantEnds(t, mine, "identifier_changed")
	e.wantEnds(t, theirs, "open")
	_, err := e.enrol.Start(t.Context(), app.StartEnrolment{Handle: enrolling.Handle, IP: mfaIP})
	checkDomainCode(t, "enrolling after the change", err, domain.CodeChallengeClosed)
	_, err = e.verify(t, mine[0].Handle, mine[0].code)
	wantCodeInvalid(t, "the old number's code", err)
	if ch := e.challenge(t, mine[0].flowID, flow.PurposeSignIn); !ch.Closed || ch.Secret != nil {
		t.Errorf("challenge %+v; want it closed and erased (I-5)", ch)
	}
}

// TestEmailChangeEndsSignIns: the same for an email change, applied by its link.
func TestEmailChangeEndsSignIns(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t, withNotify)
	mine, theirs, _ := e.signIns(t)
	s := e.mustStartEmail(t, newEmail)
	if _, err := e.link(t, e.secret(t, s.FlowID, flow.PurposeEmailChangeNew)); err != nil {
		t.Fatal(err)
	}
	e.wantEnds(t, mine, "identifier_changed")
	e.wantEnds(t, theirs, "open")
}

// TestSupportChangeEndsSignIns: the same for a change by support, which takes back an account whose
// old address somebody else reads: they must not enrol a factor of their own after it.
func TestSupportChangeEndsSignIns(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	support, err := app.NewSupportChange(e.change, controlDeps(t, e.mfaEnv).Idempotency)
	if err != nil {
		t.Fatal(err)
	}
	mine, theirs, enrolling := e.signIns(t)
	s, _, err := (&supportEnv{identifierEnv: e.identifierEnv, support: support}).begin(t, "k",
		app.StartSupportChange{AccountID: e.plainID, ClientID: "web", Type: "email", Value: newEmail})
	if err != nil {
		t.Fatal(err)
	}
	e.wantEnds(t, mine, "open")
	if got, err := e.link(t, e.secret(t, s.FlowID, flow.PurposeEmailChangeNew)); err != nil || !got.Complete {
		t.Fatalf("the link: %v, %v; want the change complete", got, err)
	}
	e.wantEnds(t, mine, "identifier_changed")
	e.wantEnds(t, theirs, "open")
	_, err = e.enrol.Start(t.Context(), app.StartEnrolment{Handle: enrolling.Handle, IP: mfaIP})
	checkDomainCode(t, "enrolling after the change", err, domain.CodeChallengeClosed)
}

// TestTakenChangeKeepsSignIns: a change that another account's value refuses ends no sign-in.
func TestTakenChangeKeepsSignIns(t *testing.T) {
	t.Parallel()
	e := newOTPEnv(t)
	mine, _, _ := e.signIns(t)
	f := e.startPhone(t, e.plainID)
	secret := e.phoneCode(t, f)
	e.givePhone(t, e.newAccount(t, "third@example.org", false), newPhone)
	checkDomainCode(t, "the change", e.verifyPhone(t, f, secret), domain.CodeIdentifierTaken)
	if diff := cmp.Diff(plainPhone, e.value(t, e.plainID, "phone")); diff != "" {
		t.Errorf("phone (-want +got):\n%s", diff)
	}
	e.wantEnds(t, mine, "open")
}

package app_test

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

const (
	phoneStart  = "phone_change.start"
	phoneVerify = "phone_change.verify"
	phoneResend = "phone_change.resend"
)

// phoneFlow is a started phone change with the session that started it.
type phoneFlow struct {
	app.ChangeStarted
	cur app.CurrentSession
}

// startPhone starts a change of id's phone to newPhone; it must succeed.
func (e *identifierEnv) startPhone(t *testing.T, id uuid.UUID) phoneFlow {
	t.Helper()
	cur, _ := e.browser(t, id)
	s, err := e.change.StartPhone(t.Context(), cur, app.StartChange{Proof: proof(mfaPassword), NewValue: newPhone, Meta: changeMeta})
	if err != nil {
		t.Fatal(err)
	}
	return phoneFlow{s, cur}
}

// givePhone gives id the verified phone value.
func (e *identifierEnv) givePhone(t *testing.T, id uuid.UUID, value string) uuid.UUID {
	t.Helper()
	ident := system.UUIDv7{}.New()
	if err := e.repo.AddIdentifier(t.Context(), id, account.NewIdentifier{ID: ident, Type: "phone", Value: value, Verified: true}); err != nil {
		t.Fatal(err)
	}
	return ident
}

func (e *identifierEnv) verifyPhone(t *testing.T, f phoneFlow, code flow.Secret) error {
	t.Helper()
	return e.change.VerifyPhone(t.Context(), f.cur, app.PhoneCode{FlowID: f.FlowID, Handle: f.Handle, Code: code, Meta: changeMeta})
}

func (e *identifierEnv) resendPhone(t *testing.T, f phoneFlow) error {
	t.Helper()
	return e.change.ResendPhone(t.Context(), f.cur, app.PhoneResend{FlowID: f.FlowID, Handle: f.Handle, Meta: changeMeta})
}

// expireCode puts every challenge past its lifetime by the environment's clock, which stands still
// and so falls behind the database's on a slow run.
func (e *identifierEnv) expireCode(t *testing.T) {
	t.Helper()
	e.exec(t, "UPDATE challenges SET expires_at = ?", e.clock.Now().Add(-time.Second))
}

func (e *identifierEnv) phoneCode(t *testing.T, f phoneFlow) flow.Secret {
	t.Helper()
	return e.secret(t, f.FlowID, flow.PurposePhoneChange)
}

// TestPhoneChange: the code goes to the new number, and verifying it swaps the phone and tells the
// account's email.
func TestPhoneChange(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	oldID := e.givePhone(t, e.plainID, oldPhone)
	f := e.startPhone(t, e.plainID)
	want := []string{"auth.phone_change_code " + app.ChallengeTargetRef(e.challenge(t, f.FlowID, flow.PurposePhoneChange).ID)}
	if diff := cmp.Diff(want, e.messages(t)); diff != "" {
		t.Errorf("messages (-want +got):\n%s", diff)
	}
	if want := e.clock.Now().Add(phoneTTL); !f.ExpiresAt.Equal(want) || len(f.Handle) == 0 {
		t.Errorf("expires %v, handle of %d bytes; want %v and a handle", f.ExpiresAt, len(f.Handle), want)
	}
	if v := e.value(t, e.plainID, "phone"); v != oldPhone {
		t.Fatalf("the phone changed at the start")
	}
	if err := e.verifyPhone(t, f, e.phoneCode(t, f)); err != nil {
		t.Fatal(err)
	}
	e.applied(t, e.plainID, "phone", newPhone, oldID)
	if diff := cmp.Diff([]string{enrolEmail}, e.changedNotices(t)); diff != "" {
		t.Errorf("the notice's recipients (-want +got):\n%s", diff)
	}
	if end := e.flowEnd(t, f.FlowID); end != "completed" {
		t.Errorf("flow %s; want completed", end)
	}
	for _, action := range []string{phoneStart, phoneVerify} {
		if a := e.last(t, action); a["outcome"] != "success" || a["flow_id"] != f.FlowID.String() {
			t.Errorf("%s audit %v", action, a)
		}
	}
	e.appliedAudit(t, phoneVerify, e.plainID, "phone", oldID)
	if n := e.failures(t, e.plainID); n != 0 {
		t.Errorf("a right code counted %d failures", n)
	}
	e.leaksNothing(t, nil, oldPhone, newPhone, enrolEmail)
}

// TestPhoneAdded: an account without a phone gains one.
func TestPhoneAdded(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	f := e.startPhone(t, e.plainID)
	if err := e.verifyPhone(t, f, e.phoneCode(t, f)); err != nil {
		t.Fatal(err)
	}
	e.applied(t, e.plainID, "phone", newPhone, uuid.Nil)
	if diff := cmp.Diff([]string{enrolEmail}, e.changedNotices(t)); diff != "" {
		t.Errorf("the notice's recipients (-want +got):\n%s", diff)
	}
}

// TestPhoneChangeNoticeWithoutEmailType: a deployment with no email type tells the old phone.
func TestPhoneChangeNoticeWithoutEmailType(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t, withTypes(t, "phone"))
	e.givePhone(t, e.plainID, oldPhone)
	f := e.startPhone(t, e.plainID)
	if err := e.verifyPhone(t, f, e.phoneCode(t, f)); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff([]string{oldPhone}, e.changedNotices(t)); diff != "" {
		t.Errorf("the notice's recipients (-want +got):\n%s", diff)
	}
}

// TestStartPhoneRefused: another account's phone, the account's own, one the policy refuses.
func TestStartPhoneRefused(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	e.givePhone(t, e.plainID, oldPhone)
	e.givePhone(t, e.accountID, newPhone)
	cur, _ := e.browser(t, e.plainID)
	var errs []error
	for _, c := range []struct {
		name, value, pw string
		code            domain.Code
	}{
		{"taken, wrong password", newPhone, "wrong password", domain.CodeReauthenticationRequired},
		{"own, wrong password", oldPhone, "wrong password", domain.CodeReauthenticationRequired},
		{"taken", newPhone, mfaPassword, domain.CodeIdentifierTaken},
		{"own", oldPhone, mfaPassword, domain.CodeValidationFailed},
		{"calling code", "+33612345678", mfaPassword, domain.CodeIdentifierNotAllowed},
	} {
		_, err := e.change.StartPhone(t.Context(), cur, app.StartChange{Proof: proof(c.pw), NewValue: c.value, Meta: changeMeta})
		errs = append(errs, err)
		if codeOf(err) != c.code {
			t.Errorf("%s: %v; want %s", c.name, err, c.code)
		}
		if c.name == "own" && !cmp.Equal(fieldsOf(err), []domain.FieldError{{Field: "new_phone", Code: domain.FieldNotAllowed}}) {
			t.Errorf("own value fields %v", fieldsOf(err))
		}
	}
	if m := e.messages(t); m != nil {
		t.Errorf("messages %v; want none", m)
	}
	e.leaksNothing(t, errs, oldPhone, newPhone, "+33612345678")
}

// TestStartPhoneRefusedSend: a send the number's limit refuses leaves the previous change open and
// writes nothing.
func TestStartPhoneRefusedSend(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	first := e.startPhone(t, e.plainID)
	before := tables(t, e.su) // the send of a moment ago fills the short window (L-7)
	_, err := e.change.StartPhone(t.Context(), first.cur, app.StartChange{Proof: proof(mfaPassword), NewValue: newPhone, Meta: changeMeta})
	wantCode(t, err, domain.CodeResendTooSoon)
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a refused send changed the tables:\n%s", diff)
	}
	if end := e.flowEnd(t, first.FlowID); end != "open" {
		t.Errorf("the previous change is %s; want open", end)
	}
}

// TestPhoneChangeRollsBack: a failure while applying leaves the change as it was, to be verified
// again.
func TestPhoneChangeRollsBack(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t, func(e *identifierEnv) { e.ideps.Outbox = failOutbox{e.ideps.Outbox} })
	f := e.startPhone(t, e.plainID)
	code := e.phoneCode(t, f)
	before := tables(t, e.su)
	if err := e.verifyPhone(t, f, code); !errors.Is(err, errOutbox) {
		t.Fatalf("%v; want the outbox's error", err)
	}
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a failure changed the tables:\n%s", diff)
	}
}

// TestPhoneChangeWrongCodes: every wrong try on the open code counts on the code (I-4), the flow
// (L-10) and the account (L-11), the one that uses the code up included; after that nothing does.
func TestPhoneChangeWrongCodes(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	f := e.startPhone(t, e.plainID)
	code := e.phoneCode(t, f)
	wrong := otherCode(code)
	for _, left := range []int{2, 1} {
		err := e.verifyPhone(t, f, wrong)
		wantCode(t, err, domain.CodeCodeInvalid)
		if got := attemptsLeft(err); got != left {
			t.Errorf("attempts left %d; want %d", got, left)
		}
		e.refusedAudit(t, phoneVerify, f.FlowID, domain.CodeCodeInvalid)
	}
	wantCode(t, e.verifyPhone(t, f, wrong), domain.CodeChallengeClosed)
	e.refusedAudit(t, phoneVerify, f.FlowID, domain.CodeChallengeClosed)
	if n := len(e.audits(t, phoneVerify)); n != 3 {
		t.Errorf("%d audit entries; want one per try", n)
	}
	counts := func() [2]int {
		return [2]int{e.failures(t, e.plainID), e.count(t, "SELECT attempts FROM flows WHERE id = ?", f.FlowID)}
	}
	if got := counts(); got != [2]int{3, 3} {
		t.Errorf("counted %v on the account and the flow; want 3 each", got)
	}
	wantCode(t, e.verifyPhone(t, f, code), domain.CodeChallengeClosed)
	if got := counts(); got != [2]int{3, 3} {
		t.Errorf("a try on a closed code counted: %v", got)
	}
	if v := e.value(t, e.plainID, "phone"); v != "" {
		t.Error("the phone changed")
	}
	if ch := e.challenge(t, f.FlowID, flow.PurposePhoneChange); !ch.Closed || ch.Consumed || ch.Secret != nil {
		t.Error("the used-up code is not closed and erased")
	}
}

// TestPhoneChangeFactorLimit: a wrong code may reach L-11; from then on no code is checked, not even
// the right one.
func TestPhoneChangeFactorLimit(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	f := e.startPhone(t, e.plainID)
	code := e.phoneCode(t, f)
	e.exec(t, "UPDATE accounts SET factor_failures = 9, factor_failures_since = now() WHERE id = ?", e.plainID)
	wantCode(t, e.verifyPhone(t, f, otherCode(code)), domain.CodeCodeInvalid)
	wantCode(t, e.verifyPhone(t, f, code), domain.CodeRateLimited)
	e.refusedAudit(t, phoneVerify, f.FlowID, domain.CodeRateLimited)
	if n := e.count(t, "SELECT attempts FROM challenges WHERE flow_id = ?", f.FlowID); n != 1 {
		t.Errorf("%d tries counted; want 1", n)
	}
}

// TestPhoneChangeFactorLimitUnderLock: an account that reached L-11 after the first check has no
// code checked.
func TestPhoneChangeFactorLimitUnderLock(t *testing.T) {
	t.Parallel()
	var e *identifierEnv
	reach := false
	e = newIdentifierEnv(t, func(e *identifierEnv) {
		e.ideps.UnitOfWork = hookUoW{UnitOfWork: e.uow, before: func() {
			if reach {
				e.exec(t, "UPDATE accounts SET factor_failures = 10, factor_failures_since = now() WHERE id = ?", e.plainID)
			}
		}}
	})
	f := e.startPhone(t, e.plainID)
	code := e.phoneCode(t, f)
	reach = true
	wantCode(t, e.verifyPhone(t, f, code), domain.CodeRateLimited)
	if ch := e.challenge(t, f.FlowID, flow.PurposePhoneChange); ch.Consumed {
		t.Error("the code was used")
	}
	if n := e.count(t, "SELECT attempts FROM challenges WHERE flow_id = ?", f.FlowID); n != 0 {
		t.Errorf("%d tries counted; want 0", n)
	}
}

// TestPhoneChangeOtherKind: the account's own flow of another kind is not a phone change's.
func TestPhoneChangeOtherKind(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	cur, _ := e.browser(t, e.plainID)
	f := phoneFlow{e.mustStartEmail(t, newEmail), cur}
	f.Handle = flow.Secret("a handle nobody was given")
	h := sha256.Sum256(f.Handle)
	e.exec(t, "UPDATE flows SET handle_hash = ? WHERE id = ?", h[:], f.FlowID)
	before := tables(t, e.su)
	wantCode(t, e.verifyPhone(t, f, flow.Secret("000000")), domain.CodeChallengeClosed)
	wantCode(t, e.resendPhone(t, f), domain.CodeChallengeClosed)
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a refusal changed the tables:\n%s", diff)
	}
}

// TestPhoneChangeForeignFlow: another account's session with the right handle and code finds
// nothing, and counts nothing.
func TestPhoneChangeForeignFlow(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	f := e.startPhone(t, e.plainID)
	code := e.phoneCode(t, f)
	e.exec(t, "UPDATE challenges SET last_sent_at = now() - interval '5 minutes'")
	other := f
	other.cur, _ = e.browser(t, e.accountID)
	noHandle := f
	noHandle.Handle = flow.Secret("not the handle")
	before := tables(t, e.su)
	for name, g := range map[string]phoneFlow{"foreign": other, "wrong handle": noHandle} {
		if err := e.verifyPhone(t, g, code); codeOf(err) != domain.CodeChallengeClosed {
			t.Errorf("%s verify: %v; want CHALLENGE_CLOSED", name, err)
		}
		if err := e.resendPhone(t, g); codeOf(err) != domain.CodeChallengeClosed {
			t.Errorf("%s resend: %v; want CHALLENGE_CLOSED", name, err)
		}
	}
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a refusal changed the tables:\n%s", diff)
	}
	f.cur, _ = e.browser(t, e.plainID) // any session of the account may verify
	if err := e.verifyPhone(t, f, code); err != nil {
		t.Errorf("another session of the account: %v", err)
	}
}

// TestPhoneChangeSession: a revoked session or a restricted account verifies and resends nothing,
// also when it became so after the middleware's check.
func TestPhoneChangeSession(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, query string
		code        domain.Code
	}{
		{"revoked", "UPDATE sessions SET revoked_at = now(), revoke_reason = 'user_revoked' WHERE account_id = ?", domain.CodeTokenInvalid},
		{"suspended", "UPDATE accounts SET status = 'suspended', status_reason = 'admin_action' WHERE id = ?", domain.CodeAccountRestricted},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newIdentifierEnv(t)
			f := e.startPhone(t, e.plainID)
			code := e.phoneCode(t, f)
			e.exec(t, "UPDATE challenge_sends SET sent_at = now() - interval '5 minutes'")
			e.exec(t, "UPDATE challenges SET last_sent_at = now() - interval '5 minutes'")
			e.exec(t, c.query, e.plainID)
			before := tables(t, e.su)
			wantCode(t, e.verifyPhone(t, f, code), c.code)
			wantCode(t, e.resendPhone(t, f), c.code)
			if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
				t.Errorf("a refusal changed the tables:\n%s", diff)
			}
		})
	}
}

// TestPhoneChangeRace: two accounts verifying one number at once: one gets it, the other
// IDENTIFIER_TAKEN, keeping its old phone (I-1).
func TestPhoneChangeRace(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	third := e.newAccount(t, "third@example.org", false)
	e.givePhone(t, e.plainID, oldPhone)
	e.givePhone(t, third, "+447400333444")
	a := e.startPhone(t, e.plainID)
	e.exec(t, "UPDATE challenge_sends SET sent_at = now() - interval '5 minutes'")
	b := e.startPhone(t, third)
	codeA, codeB := e.phoneCode(t, a), e.phoneCode(t, b)
	errs := together(func() error { return e.verifyPhone(t, a, codeA) }, func() error { return e.verifyPhone(t, b, codeB) })
	won := 0
	for i, c := range []struct {
		f   phoneFlow
		id  uuid.UUID
		old string
	}{{a, e.plainID, oldPhone}, {b, third, "+447400333444"}} {
		v, end := e.value(t, c.id, "phone"), e.flowEnd(t, c.f.FlowID)
		switch {
		case errs[i] == nil && v == newPhone && end == "completed":
			won++
		case hasDomainCode(errs[i], domain.CodeIdentifierTaken) && v == c.old && end == "identifier_taken":
		default:
			t.Errorf("answer %v with the phone %q and the flow %s", errs[i], v, end)
		}
	}
	if won != 1 {
		t.Errorf("%d accounts got the number; want 1", won)
	}
}

// TestPhoneChangeCodeOnce: the right code sent four times at once applies the change once.
func TestPhoneChangeCodeOnce(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	f := e.startPhone(t, e.plainID)
	code := e.phoneCode(t, f)
	fn := func() error { return e.verifyPhone(t, f, code) }
	ok := 0
	for _, err := range together(fn, fn, fn, fn) {
		if err == nil {
			ok++
		} else if !hasDomainCode(err, domain.CodeChallengeClosed) {
			t.Errorf("%v; want nil or CHALLENGE_CLOSED", err)
		}
	}
	if ok != 1 || e.failures(t, e.plainID) != 0 {
		t.Errorf("%d accepted, %d failures counted; want 1 and 0", ok, e.failures(t, e.plainID))
	}
	e.applied(t, e.plainID, "phone", newPhone, uuid.Nil)
}

// TestResendPhone (TDD-02 §2.4): the open code again after resend_after; a new one, to the same
// number, once it expired or the cooldown after its tries passed; and nothing past the limits.
func TestResendPhone(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	f := e.startPhone(t, e.plainID)
	first := e.challenge(t, f.FlowID, flow.PurposePhoneChange)
	wantCode(t, e.resendPhone(t, f), domain.CodeResendTooSoon)

	// The code's own wait holds even where the number's limits would allow a send.
	e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '2 minutes'")
	wantCode(t, e.resendPhone(t, f), domain.CodeResendTooSoon)

	past := func() {
		e.exec(t, "UPDATE challenge_sends SET sent_at = sent_at - interval '2 minutes'")
		e.exec(t, "UPDATE challenges SET last_sent_at = last_sent_at - interval '2 minutes'")
	}
	past()
	if err := e.resendPhone(t, f); err != nil {
		t.Fatal(err)
	}
	if ch := e.challenge(t, f.FlowID, flow.PurposePhoneChange); ch.ID != first.ID || ch.Sends != 2 {
		t.Errorf("resend opened a new code or did not count: %d sends", ch.Sends)
	}

	past()
	e.expireCode(t)
	before := tables(t, e.su)
	e.exhaust(t, app.RuleSendIP)
	wantCode(t, e.resendPhone(t, f), domain.CodeRateLimited)
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a refused resend changed the tables:\n%s", diff)
	}
	if a := e.last(t, phoneResend); a["outcome"] != "success" || a["flow_id"] != f.FlowID.String() {
		t.Errorf("audit %v; want the last success, as per-IP refusals are not audited", a)
	}
}

// TestResendPhoneNewCode: an expired or used-up code is replaced by one to the same number, which
// verifies the change.
func TestResendPhoneNewCode(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"expired", "exhausted"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			e := newIdentifierEnv(t)
			f := e.startPhone(t, e.plainID)
			first, code := e.challenge(t, f.FlowID, flow.PurposePhoneChange), e.phoneCode(t, f)
			if how == "expired" {
				e.expireCode(t)
			} else {
				for range challengeRules.MaxAttempts {
					_ = e.verifyPhone(t, f, otherCode(code))
				}
				e.exec(t, "UPDATE challenge_sends SET sent_at = now() - interval '5 minutes'")
				wantCode(t, e.resendPhone(t, f), domain.CodeResendTooSoon) // the cooldown (L-9)
				e.exec(t, "UPDATE challenges SET closed_at = now() - interval '16 minutes'")
			}
			e.exec(t, "UPDATE challenge_sends SET sent_at = now() - interval '5 minutes'")
			if err := e.resendPhone(t, f); err != nil {
				t.Fatal(err)
			}
			second := e.challenge(t, f.FlowID, flow.PurposePhoneChange)
			if second.ID == first.ID {
				t.Fatal("no new code")
			}
			if n := e.count(t, "SELECT count(*) FROM challenges WHERE id = ? AND closed_at IS NOT NULL AND secret IS NULL", first.ID); n != 1 {
				t.Error("the replaced code is not closed and erased")
			}
			wantCode(t, e.verifyPhone(t, f, otherCode(e.phoneCode(t, f))), domain.CodeCodeInvalid)
			if err := e.verifyPhone(t, f, e.phoneCode(t, f)); err != nil {
				t.Fatal(err)
			}
			e.applied(t, e.plainID, "phone", newPhone, uuid.Nil)
		})
	}
}

// TestResendPhoneRefusedRollsBack: a send refused by the number's limit replaces no code.
func TestResendPhoneRefusedRollsBack(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	f := e.startPhone(t, e.plainID)
	e.expireCode(t)
	before := tables(t, e.su) // the send of a moment ago fills the short window (L-7)
	wantCode(t, e.resendPhone(t, f), domain.CodeResendTooSoon)
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a refused resend changed the tables:\n%s", diff)
	}
}

// TestPhoneChangeExpired: past the flow's lifetime nothing verifies.
func TestPhoneChangeExpired(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	f := e.startPhone(t, e.plainID)
	code := e.phoneCode(t, f)
	e.exec(t, "UPDATE flows SET expires_at = now() - interval '1 second' WHERE id = ?", f.FlowID)
	wantCode(t, e.verifyPhone(t, f, code), domain.CodeChallengeClosed)
	wantCode(t, e.resendPhone(t, f), domain.CodeChallengeClosed)
}

// TestPhoneChangeOriginAndLimits: each step checks the client's own Origin, and L-12 or L-8.
func TestPhoneChangeOriginAndLimits(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	f := e.startPhone(t, e.plainID)
	code := e.phoneCode(t, f)
	bad := app.RequestMeta{IP: mfaIP, Origin: otherOrigin}
	refusedOrigin(t, e.su, phoneStart, func() error {
		_, err := e.change.StartPhone(t.Context(), f.cur, app.StartChange{Proof: proof(mfaPassword), NewValue: newPhone, Meta: bad})
		return err
	})
	if n := e.limiter.Hits(app.RuleSendIP, app.IPKey(mfaIP)); n != 1 { // the start that succeeded
		t.Errorf("L-8 counted %d; want 1: a foreign Origin counts nothing", n)
	}
	refusedOrigin(t, e.su, phoneVerify, func() error {
		return e.change.VerifyPhone(t.Context(), f.cur, app.PhoneCode{FlowID: f.FlowID, Handle: f.Handle, Code: code, Meta: bad})
	})
	refusedOrigin(t, e.su, phoneResend, func() error {
		return e.change.ResendPhone(t.Context(), f.cur, app.PhoneResend{FlowID: f.FlowID, Handle: f.Handle, Meta: bad})
	})
	e.exhaust(t, app.RuleVerifyIP)
	wantCode(t, e.verifyPhone(t, f, code), domain.CodeRateLimited)
	if n := e.count(t, "SELECT attempts FROM challenges WHERE flow_id = ?", f.FlowID); n != 0 {
		t.Errorf("a code was checked past L-12: %d tries", n)
	}
}

// attemptsLeft is err's attempts_left, -1 without one.
func attemptsLeft(err error) int {
	var de *domain.Error
	if !errors.As(err, &de) || de.AttemptsLeft == nil {
		return -1
	}
	return *de.AttemptsLeft
}

package app_test

import (
	"context"
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
)

// smsLimit is the tests' SMS budget, which only a test that spends it reaches.
const smsLimit = 1000

// testBudget is a budget whose Left, when stale, says that one message is left whatever there is, as
// it does to a request that read it before others spent it.
type testBudget struct {
	app.SMSBudget
	stale bool
}

func (b *testBudget) Left(ctx context.Context) (app.SMSLeft, error) {
	l, err := b.SMSBudget.Left(ctx)
	if b.stale {
		l.Left = 1
	}
	return l, err
}

// wantSpent checks the refusal of a message over the SMS budget: UNAVAILABLE until the next hour.
func wantSpent(t *testing.T, err error) {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != domain.CodeUnavailable || de.RetryAfter <= 0 || !errors.Is(err, app.ErrSMSBudgetSpent) {
		t.Fatalf("err = %v; want the SMS budget's UNAVAILABLE with a retry time", err)
	}
}

// outgoing opens a challenge on id and returns its message.
func (e challengesEnv) outgoing(t *testing.T, id account.Identifier, m flow.Method) app.Outgoing {
	t.Helper()
	ch, err := e.c.OpenVerification(t.Context(), flowID, id, m)
	if err != nil {
		t.Fatal(err)
	}
	return app.Outgoing{Account: acct, Challenge: ch, IdentifierID: id.ID}
}

// TestChallengesSMSBudget (L-13): a message by SMS takes one from the budget, and nothing else does.
func TestChallengesSMSBudget(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		id      account.Identifier
		method  flow.Method
		channel message.Channel
		n       int
		counts  app.SendCounts
		left    int
		sent    int
		taken   int
		spent   bool
	}{
		{name: "sms", id: phoneID, method: flow.MethodSMSOTP, channel: message.SMS, n: 1, left: 2, sent: 1, taken: 1},
		{name: "a batch", id: phoneID, method: flow.MethodSMSOTP, channel: message.SMS, n: 3, left: 5, sent: 3, taken: 3},
		{name: "a batch over the budget", id: phoneID, method: flow.MethodSMSOTP, channel: message.SMS, n: 3, left: 2, sent: 2, taken: 2},
		{name: "a batch cut by L-7", id: phoneID, method: flow.MethodSMSOTP, channel: message.SMS, n: 3, counts: app.SendCounts{Long: 4}, left: 5, sent: 1, taken: 1},
		{name: "spent", id: phoneID, method: flow.MethodSMSOTP, channel: message.SMS, n: 1, spent: true},
		{name: "none to send", id: phoneID, method: flow.MethodSMSOTP, channel: message.SMS},
		{name: "email", id: emailID, method: flow.MethodEmailLink, channel: message.Email, n: 1, sent: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newChallengesEnv(t)
			e.sms.Set(tt.left)
			e.flows.counts = tt.counts
			var out []app.Outgoing
			for range tt.n {
				out = append(out, e.outgoing(t, tt.id, tt.method))
			}
			sent, err := e.c.SendBatch(t.Context(), tt.id.Type, tt.id.Value, tt.channel, out)
			if tt.spent {
				wantSpent(t, err)
			} else if err != nil {
				t.Fatal(err)
			}
			if sent != tt.sent || len(e.outbox.requests) != tt.sent || len(e.flows.sends) != tt.sent || e.sms.Taken() != tt.taken {
				t.Errorf("sent %d, wrote %d, recorded %d, took %d; want %d sent, %d taken",
					sent, len(e.outbox.requests), len(e.flows.sends), e.sms.Taken(), tt.sent, tt.taken)
			}
		})
	}
}

// TestChallengesSMSBudgetAfterLimits: a send that L-7 refuses takes nothing from the budget, and a
// budget that cannot be read fails the send.
func TestChallengesSMSBudgetAfterLimits(t *testing.T) {
	t.Parallel()
	e := newChallengesEnv(t)
	out := []app.Outgoing{e.outgoing(t, phoneID, flow.MethodSMSOTP)}
	e.flows.counts = app.SendCounts{Short: 1, Long: 1}
	if _, err := e.c.SendBatch(t.Context(), "phone", phoneID.Value, message.SMS, out); err == nil || e.sms.Taken() != 0 {
		t.Errorf("a send over L-7: err %v, took %d; want a refusal and 0", err, e.sms.Taken())
	}
	e.flows.counts = app.SendCounts{}
	boom := errors.New("boom")
	e.sms.Fail(boom)
	if _, err := e.c.SendBatch(t.Context(), "phone", phoneID.Value, message.SMS, out); !errors.Is(err, boom) || len(e.outbox.requests) != 0 {
		t.Errorf("a failing budget: err %v, %d messages; want boom and none", err, len(e.outbox.requests))
	}
}

// TestChallengesSMSAvailable: the check before a lookup refuses a message by SMS alone, once the
// budget is spent, and takes nothing.
func TestChallengesSMSAvailable(t *testing.T) {
	t.Parallel()
	e := newChallengesEnv(t)
	e.sms.Set(1)
	if err := e.c.SMSAvailable(t.Context(), message.SMS); err != nil || e.sms.Taken() != 0 {
		t.Errorf("one left: %v, took %d; want nil and 0", err, e.sms.Taken())
	}
	e.sms.Set(0)
	wantSpent(t, e.c.SMSAvailable(t.Context(), message.SMS))
	if err := e.c.SMSAvailable(t.Context(), message.Email); err != nil {
		t.Errorf("email: %v; want nil", err)
	}
	boom := errors.New("boom")
	e.sms.Fail(boom)
	if err := e.c.SMSAvailable(t.Context(), message.SMS); !errors.Is(err, boom) {
		t.Errorf("a failing budget: %v; want boom", err)
	}
}

// TestNoticeSMSBudget: a notice by SMS takes one from the budget and is skipped over it; one by email
// takes none.
func TestNoticeSMSBudget(t *testing.T) {
	t.Parallel()
	phoneOnly := map[string]identifier.Policy{"phone": phonePol}
	e := newNotices(t, phoneOnly, false, ident(1, "phone", true, nil))
	e.sms.Set(1)
	if skip := send(t, e, mfaChanged); skip != "" || e.sms.Taken() != 1 {
		t.Errorf("within the budget: skip %q, took %d; want none, 1", skip, e.sms.Taken())
	}
	if skip := send(t, e, mfaChanged); skip != app.NoticeOverBudget || len(e.outbox.requests) != 1 {
		t.Errorf("over the budget: skip %q, %d messages; want %q and no more than the first", skip, len(e.outbox.requests), app.NoticeOverBudget)
	}
	boom := errors.New("boom")
	e.sms.Fail(boom)
	if _, err := e.notices.Send(t.Context(), acct, mfaChanged); !errors.Is(err, boom) {
		t.Errorf("a failing budget: %v; want boom", err)
	}
	e = newNotices(t, map[string]identifier.Policy{"email": emailPol, "phone": phonePol}, false, ident(2, "email", true, nil))
	e.sms.Set(0)
	if skip := send(t, e, mfaChanged); skip != "" {
		t.Errorf("by email with the budget spent: skip %q; want sent", skip)
	}
}

// TestNoticeSendEachSMSBudget: over the budget, a notice to every address still goes by email, and
// says that the phone was left out.
func TestNoticeSendEachSMSBudget(t *testing.T) {
	t.Parallel()
	e := newNotices(t, map[string]identifier.Policy{"email": emailPol, "phone": phonePol}, false)
	e.sms.Set(0)
	n, skip, err := e.notices.SendEach(t.Context(), acct,
		app.Notice{Purpose: message.NoticeEmailChangeRequested, Variables: emailChangeVars},
		[]account.Identifier{ident(2, "phone", true, nil), ident(1, "email", true, nil)})
	if n != 1 || skip != app.NoticeOverBudget || err != nil {
		t.Errorf("SendEach = %d, %q, %v; want 1 sent and %q", n, skip, err, app.NoticeOverBudget)
	}
	if diff := cmp.Diff([]string{"email " + app.IdentifierRef(fakes.ID(1))}, e.recipients()); diff != "" {
		t.Errorf("recipients (-want +got):\n%s", diff)
	}
}

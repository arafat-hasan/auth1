package app_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// TestSendSignInCode: a sign-in code (TDD-02 §5.2) is a sign_in challenge that lives OTPTTL, sent
// as auth.sign_in_code by the method's channel, with references only.
func TestSendSignInCode(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		id      account.Identifier
		method  flow.Method
		channel message.Channel
	}{
		{phoneID, flow.MethodSMSOTP, message.SMS},
		{emailID, flow.MethodEmailCode, message.Email},
	} {
		t.Run(string(tt.method), func(t *testing.T) {
			t.Parallel()
			e := newChallengesEnv(t)
			ctx := context.Background()
			ch, err := e.c.OpenSignIn(ctx, flowID, tt.id, tt.method)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.c.Send(ctx, acct, ch, tt.id, tt.channel); err != nil {
				t.Fatal(err)
			}
			deadline := now.Add(e.c.OTPTTL())
			if want := now.Add(5 * time.Minute); !ch.ExpiresAt.Equal(want) || !deadline.Equal(want) {
				t.Errorf("the code expires at %v, OTPTTL gives %v; want %v", ch.ExpiresAt, deadline, want)
			}
			if nc := e.flows.opened[0]; nc.Purpose != flow.PurposeSignIn || nc.Method != tt.method || nc.FlowID != flowID || *nc.IdentifierID != tt.id.ID {
				t.Errorf("opened a %s challenge by %s", nc.Purpose, nc.Method)
			}
			want := []app.DeliveryRequest{{RequestID: ch.ID.String() + ":1", Type: "auth.sign_in_code", Channel: string(tt.channel),
				Locale: acct.Locale, Recipient: app.IdentifierRef(tt.id.ID), Deadline: &deadline,
				Variables: map[string]any{"code": "auth1:secret:" + ch.ID.String()}}}
			if diff := cmp.Diff(want, e.outbox.requests); diff != "" {
				t.Errorf("requests (-want +got):\n%s", diff)
			}
		})
	}
}

// TestOpenSignInRefusesLink: a sign-in challenge is a code, never a link.
func TestOpenSignInRefusesLink(t *testing.T) {
	t.Parallel()
	e := newChallengesEnv(t)
	if _, err := e.c.OpenSignIn(context.Background(), flowID, emailID, flow.MethodEmailLink); !errors.Is(err, app.ErrMessageInvalid) {
		t.Errorf("OpenSignIn by link = %v; want ErrMessageInvalid", err)
	}
	if len(e.flows.opened) != 0 {
		t.Error("a link challenge was opened")
	}
}

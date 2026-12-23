package app_test

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// TestOpenResetChallenges checks the challenges of a password reset (TDD-02 §2.3, §6) and of an
// invitation (§8), which is a link like the reset's. The reset: the
// link by email, stored as its SHA-256 and living LinkTTL, and the SMS step-up code, stored as
// its MAC and living OTPTTL.
func TestOpenResetChallenges(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		open    func(*app.Challenges) (flow.ChallengeRecord, error)
		id      account.Identifier
		purpose flow.Purpose
		method  flow.Method
		ttl     time.Duration
		mac     func(id uuid.UUID, secret []byte) []byte
	}{
		{"reset link", func(c *app.Challenges) (flow.ChallengeRecord, error) {
			return c.OpenResetLink(context.Background(), flowID, emailID)
		}, emailID, flow.PurposeResetLink, flow.MethodEmailLink, challengeRules.LinkTTL, func(_ uuid.UUID, s []byte) []byte {
			h := sha256.Sum256(s)
			return h[:]
		}},
		{"step-up code", func(c *app.Challenges) (flow.ChallengeRecord, error) {
			return c.OpenResetStepUp(context.Background(), flowID, phoneID)
		}, phoneID, flow.PurposeResetStepUp, flow.MethodSMSOTP, challengeRules.OTPTTL, testMAC{}.OTP},
		{"invitation", func(c *app.Challenges) (flow.ChallengeRecord, error) {
			return c.OpenInvitation(context.Background(), flowID, emailID)
		}, emailID, flow.PurposeInvitation, flow.MethodEmailLink, challengeRules.LinkTTL, func(_ uuid.UUID, s []byte) []byte {
			h := sha256.Sum256(s)
			return h[:]
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newChallengesEnv(t)
			got, err := tt.open(e.c)
			if err != nil {
				t.Fatal(err)
			}
			if len(e.flows.opened) != 1 {
				t.Fatalf("opened %d challenges; want 1", len(e.flows.opened))
			}
			nc := e.flows.opened[0]
			idID := tt.id.ID
			want := flow.NewChallengeRecord{
				ID: nc.ID, FlowID: flowID, Purpose: tt.purpose, Method: tt.method,
				IdentifierID: &idID, TargetType: tt.id.Type, TargetValue: tt.id.Value,
				SecretMAC: tt.mac(nc.ID, nc.Secret), Secret: nc.Secret, MaxAttempts: 3, ExpiresAt: now.Add(tt.ttl),
			}
			if diff := cmp.Diff(want, nc); diff != "" {
				t.Errorf("opened (-want +got):\n%s", diff)
			}
			if got.ID != nc.ID || got.Purpose != tt.purpose || got.Method != tt.method {
				t.Errorf("record = %+v; want the opened challenge", got)
			}
		})
	}
}

// TestSendResetMessages checks that the reset challenges go as their own messages (TDD-06 §7):
// the link as auth.password_reset_link, not as an email-verification link, and the code as
// auth.password_reset_code by SMS.
func TestSendResetMessages(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		open    func(*app.Challenges) (flow.ChallengeRecord, error)
		id      account.Identifier
		channel message.Channel
		want    app.DeliveryRequest
	}{
		{"reset link", func(c *app.Challenges) (flow.ChallengeRecord, error) {
			return c.OpenResetLink(context.Background(), flowID, emailID)
		}, emailID, message.Email, app.DeliveryRequest{
			Type: "auth.password_reset_link", Channel: "email", Variables: map[string]any{"link": "auth1:link:"},
		}},
		{"step-up code", func(c *app.Challenges) (flow.ChallengeRecord, error) {
			return c.OpenResetStepUp(context.Background(), flowID, phoneID)
		}, phoneID, message.SMS, app.DeliveryRequest{
			Type: "auth.password_reset_code", Channel: "sms", Variables: map[string]any{"code": "auth1:secret:"},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newChallengesEnv(t)
			ch, err := tt.open(e.c)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.c.Send(context.Background(), acct, ch, tt.id, tt.channel); err != nil {
				t.Fatal(err)
			}
			if len(e.outbox.requests) != 1 {
				t.Fatalf("wrote %d requests; want 1", len(e.outbox.requests))
			}
			deadline := ch.ExpiresAt
			want := tt.want
			want.RequestID = ch.ID.String() + ":1"
			want.Locale, want.Recipient, want.Deadline = acct.Locale, app.IdentifierRef(tt.id.ID), &deadline
			want.Variables = map[string]any{}
			for k, v := range tt.want.Variables {
				want.Variables[k] = v.(string) + ch.ID.String()
			}
			if diff := cmp.Diff(want, e.outbox.requests[0]); diff != "" {
				t.Errorf("request (-want +got):\n%s", diff)
			}
		})
	}
}

// TestSendInvitation checks that an invitation challenge goes as auth.invitation_link with the
// display name's reference (TDD-06 §7), not as an email-verification link.
func TestSendInvitation(t *testing.T) {
	t.Parallel()
	e := newChallengesEnv(t)
	ch, err := e.c.OpenInvitation(context.Background(), flowID, emailID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.c.Send(context.Background(), acct, ch, emailID, message.Email); err != nil {
		t.Fatal(err)
	}
	deadline := ch.ExpiresAt
	want := []app.DeliveryRequest{{
		RequestID: ch.ID.String() + ":1", Type: "auth.invitation_link", Channel: "email", Locale: acct.Locale,
		Recipient: app.IdentifierRef(emailID.ID), Deadline: &deadline,
		Variables: map[string]any{"link": app.LinkRef(ch.ID), "display_name": app.DisplayNameRef(acct.ID)},
	}}
	if diff := cmp.Diff(want, e.outbox.requests); diff != "" {
		t.Errorf("requests (-want +got):\n%s", diff)
	}
}

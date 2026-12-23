package app_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

const (
	newEmail = "new@example.net"
	newPhone = "+447400999888"
)

// TestOpenChangeChallenges checks the challenges of an identifier change (TDD-02 §7): the old
// email's names the identifier, and one to a value under change names none and holds the value.
func TestOpenChangeChallenges(t *testing.T) {
	t.Parallel()
	link := func(_ uuid.UUID, s []byte) []byte {
		h := sha256.Sum256(s)
		return h[:]
	}
	old := emailID.ID
	tests := []struct {
		name  string
		open  func(*app.Challenges) (flow.ChallengeRecord, error)
		want  flow.NewChallengeRecord
		ttl   time.Duration
		mac   func(id uuid.UUID, secret []byte) []byte
		send  app.Addressed
		wants app.DeliveryRequest
	}{
		{
			name: "old email",
			open: func(c *app.Challenges) (flow.ChallengeRecord, error) {
				return c.OpenEmailChangeOld(context.Background(), flowID, emailID)
			},
			want: flow.NewChallengeRecord{Purpose: flow.PurposeEmailChangeOld, Method: flow.MethodEmailLink, IdentifierID: &old,
				TargetType: "email", TargetValue: emailID.Value},
			ttl: challengeRules.LinkTTL, mac: link,
			send:  app.Addressed{Type: "email", Value: emailID.Value, Channel: message.Email},
			wants: app.DeliveryRequest{Type: "auth.email_change_confirm_old", Channel: "email"},
		},
		{
			name: "new email",
			open: func(c *app.Challenges) (flow.ChallengeRecord, error) {
				return c.OpenEmailChangeNew(context.Background(), flowID, newEmail)
			},
			want: flow.NewChallengeRecord{Purpose: flow.PurposeEmailChangeNew, Method: flow.MethodEmailLink,
				TargetType: "email", TargetValue: newEmail},
			ttl: challengeRules.LinkTTL, mac: link,
			send:  app.Addressed{Type: "email", Value: newEmail, Channel: message.Email},
			wants: app.DeliveryRequest{Type: "auth.email_change_confirm_new", Channel: "email"},
		},
		{
			name: "new phone",
			open: func(c *app.Challenges) (flow.ChallengeRecord, error) {
				return c.OpenPhoneChange(context.Background(), flowID, newPhone)
			},
			want: flow.NewChallengeRecord{Purpose: flow.PurposePhoneChange, Method: flow.MethodSMSOTP,
				TargetType: "phone", TargetValue: newPhone},
			ttl: challengeRules.OTPTTL, mac: testMAC{}.OTP,
			send:  app.Addressed{Type: "phone", Value: newPhone, Channel: message.SMS},
			wants: app.DeliveryRequest{Type: "auth.phone_change_code", Channel: "sms"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newChallengesEnv(t)
			ch, err := tt.open(e.c)
			if err != nil {
				t.Fatal(err)
			}
			if len(e.flows.opened) != 1 {
				t.Fatalf("opened %d challenges; want 1", len(e.flows.opened))
			}
			nc, want := e.flows.opened[0], tt.want
			want.ID, want.FlowID, want.Secret, want.SecretMAC = nc.ID, flowID, nc.Secret, tt.mac(nc.ID, nc.Secret)
			want.MaxAttempts, want.ExpiresAt = 3, now.Add(tt.ttl)
			if diff := cmp.Diff(want, nc); diff != "" {
				t.Errorf("opened (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(want.IdentifierID, ch.IdentifierID); diff != "" {
				t.Errorf("record's identifier (-want +got):\n%s", diff)
			}

			tt.send.Outgoing = app.Outgoing{Account: acct, Challenge: ch}
			if ch.IdentifierID != nil {
				tt.send.Outgoing.IdentifierID = *ch.IdentifierID
			}
			if err := e.c.SendAll(t.Context(), []app.Addressed{tt.send}); err != nil {
				t.Fatal(err)
			}
			req, deadline := tt.wants, ch.ExpiresAt
			req.RequestID, req.Locale, req.Deadline = ch.ID.String()+":1", acct.Locale, &deadline
			req.Recipient, req.Variables = app.ChallengeTargetRef(ch.ID), map[string]any{"link": app.LinkRef(ch.ID)}
			if want.IdentifierID != nil {
				req.Recipient = app.IdentifierRef(old)
			}
			if want.Method == flow.MethodSMSOTP {
				req.Variables = map[string]any{"code": app.SecretRef(ch.ID)}
			}
			if len(e.outbox.requests) != 1 {
				t.Fatalf("wrote %d requests; want 1", len(e.outbox.requests))
			}
			if diff := cmp.Diff(req, e.outbox.requests[0]); diff != "" {
				t.Errorf("request (-want +got):\n%s", diff)
			}
		})
	}
}

// TestSendAllOrder: the addresses are locked by type, then value, whatever order they come in.
func TestSendAllOrder(t *testing.T) {
	t.Parallel()
	e := newChallengesEnv(t)
	var out []app.Addressed
	for _, v := range []string{"phone:+447400000002", "email:b@example.org", "phone:+447400000001", "email:a@example.org"} {
		ch, err := e.c.OpenEmailChangeNew(t.Context(), flowID, v[6:])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, app.Addressed{Type: v[:5], Value: v[6:], Channel: message.Email,
			Outgoing: app.Outgoing{Account: acct, Challenge: ch}})
	}
	if err := e.c.SendAll(t.Context(), out); err != nil {
		t.Fatal(err)
	}
	want := []string{"email:a@example.org", "email:b@example.org", "phone:+447400000001", "phone:+447400000002"}
	if diff := cmp.Diff(want, e.flows.targets); diff != "" {
		t.Errorf("addresses locked (-want +got):\n%s", diff)
	}
	if len(e.outbox.requests) != 4 {
		t.Errorf("wrote %d requests; want 4", len(e.outbox.requests))
	}
}

// TestSendAllRefused: a refusal of any address is the answer, for the caller to roll back.
func TestSendAllRefused(t *testing.T) {
	t.Parallel()
	e := newChallengesEnv(t)
	e.flows.counts = app.SendCounts{Long: challengeRules.MaxLong}
	ch, err := e.c.OpenEmailChangeNew(t.Context(), flowID, newEmail)
	if err != nil {
		t.Fatal(err)
	}
	a := app.Addressed{Type: "email", Value: newEmail, Channel: message.Email, Outgoing: app.Outgoing{Account: acct, Challenge: ch}}
	wantCode(t, e.c.SendAll(t.Context(), []app.Addressed{a}), domain.CodeRateLimited)
	if len(e.outbox.requests) != 0 {
		t.Errorf("wrote %d requests; want none", len(e.outbox.requests))
	}
	if s := fmt.Sprintf("%v %+v %#v", a, a, a); strings.Contains(s, newEmail) {
		t.Errorf("an address prints: %s", s)
	}
}

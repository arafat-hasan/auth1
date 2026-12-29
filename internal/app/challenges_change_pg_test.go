package app_test

import (
	"context"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// slowLocks pauses after each address lock, so two transactions that lock two addresses in
// opposite orders both hold their first before either asks for its second.
type slowLocks struct{ app.Flows }

func (s slowLocks) SendCounts(ctx context.Context, typ, value string, w app.SendWindows) (app.SendCounts, error) {
	n, err := s.Flows.SendCounts(ctx, typ, value, w)
	time.Sleep(200 * time.Millisecond)
	return n, err
}

// challengesOn returns challenges on e's database, through flows, under rules.
func challengesOn(t *testing.T, e *mfaEnv, flows app.Flows, rules app.ChallengeRules) *app.Challenges {
	t.Helper()
	return challengesMAC(t, e, flows, rules, e.mac)
}

// challengesMAC is challengesOn with the MAC given.
func challengesMAC(t *testing.T, e *mfaEnv, flows app.Flows, rules app.ChallengeRules, mac app.MAC) *app.Challenges {
	t.Helper()
	types, errs := message.NewTypes(nil)
	if errs != nil {
		t.Fatal(errs)
	}
	ids := system.UUIDv7{}
	c, err := app.NewChallenges(flows, postgres.NewOutbox(e.db, ids), app.NewMessages(types), mac, ids, e.clock, e.sms, e.metrics, rand.Reader, rules)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestSendAllOppositeOrders: one change sending to A then B and another to B then A at once do
// not deadlock (TDD-07 §5).
func TestSendAllOppositeOrders(t *testing.T) {
	t.Parallel()
	e := newMFAEnv(t)
	rules := challengeRules
	rules.MaxShort, rules.MaxLong = 100, 100
	c := challengesOn(t, e, slowLocks{e.flows}, rules)
	const a, b = "a@example.net", "b@example.net"
	accounts := []uuid.UUID{e.accountID, e.newAccount(t, "other@example.org", false)}
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i, values := range [][2]string{{a, b}, {b, a}} {
		wg.Go(func() {
			errs[i] = e.uow.Do(t.Context(), func(ctx context.Context) error {
				acc, err := e.repo.GetForUpdate(ctx, accounts[i])
				if err != nil {
					return err
				}
				return sendChange(ctx, e, c, acc, values)
			})
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("change %d: %v", i, err)
		}
	}
}

// sendChange opens an email change of acc with a challenge to each value and sends them.
func sendChange(ctx context.Context, e *mfaEnv, c *app.Challenges, acc account.Account, values [2]string) error {
	id := system.UUIDv7{}.New()
	if err := e.flows.Open(ctx, flow.NewFlow{ID: id, Kind: flow.KindEmailChange, AccountID: acc.ID, ClientID: "web",
		HandleHash: id[:], State: flow.EmailChangeState{ConfirmOld: flow.ConfirmOldNotify}, ExpiresAt: e.clock.Now().Add(time.Hour)}); err != nil {
		return err
	}
	var out []app.Addressed
	for _, v := range values {
		ch, err := c.OpenEmailChangeNew(ctx, id, v)
		if err != nil {
			return err
		}
		out = append(out, app.Addressed{Type: "email", Value: v, Channel: message.Email, Outgoing: app.Outgoing{Account: acc, Challenge: ch}})
	}
	return c.SendAll(ctx, out)
}

package app

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// StartEmail reauthenticates the caller and starts a change of their email, or the addition of one
// to an account with none (TDD-02 §7.1, POST /v1/me/email-changes). It cancels an earlier change.
//
// Before the password come the checks that do not depend on it: the client has a link base, else
// VALIDATION_FAILED, as no link could be sent; the Origin; the address's form; L-8 for each
// message. Then, after the reauthentication and in its transaction, the address must be free and
// not the account's own, the flow and its links are opened, and every link is sent or none: a send
// that L-7 or L-9 refuses rolls everything back, the cancellation of the earlier change included.
// With confirm_old required the current address must confirm too; with notify, it gets a notice.
func (c *IdentifierChange) StartEmail(ctx context.Context, cur CurrentSession, cmd StartChange) (ChangeStarted, error) {
	const op = auditEmailChangeStart
	email := identifier.Email{}
	fail := func(err error) (ChangeStarted, error) {
		return ChangeStarted{}, refuse(ctx, c.d.Audit, c.d.Logger, callerEntry(cur, cmd.Meta, op), op, err)
	}
	if !c.o.LinkClients[cur.ClientID] {
		return fail(&domain.Error{Code: domain.CodeValidationFailed, Detail: "the client has no link address to confirm an email at"})
	}
	messages := 1
	if c.o.ConfirmOld == flow.ConfirmOldRequired {
		messages = 2
	}
	value, audited, err := c.newValue(ctx, cur, cmd, email.Name(), messages)
	if err != nil {
		if !audited {
			return ChangeStarted{}, err
		}
		return fail(err)
	}
	passed, err := c.d.Reauth.Password(ctx, ReauthRequest{Current: cur, Proof: cmd.Proof, Meta: cmd.Meta, Action: op})
	if err != nil {
		return ChangeStarted{}, err
	}
	// Nobody receives this handle: the links confirm the change. LockFlow needs every flow to have one.
	handle, err := flow.NewHandle(c.d.Rand)
	if err != nil {
		return ChangeStarted{}, fmt.Errorf("%s: %w", op, err)
	}
	h := sha256.Sum256(handle)
	now := c.d.Clock.Now()
	out := ChangeStarted{FlowID: c.d.IDs.New(), ExpiresAt: now.Add(c.d.Challenges.rules.LinkTTL)}
	err = c.d.Reauth.Do(ctx, passed, func(ctx context.Context, in Reauthenticated) (answer, err error) {
		current, err := c.current(ctx, in.Account.ID, email.Name())
		if err != nil {
			return nil, err
		}
		if answer, err := c.available(ctx, email.Name(), value, "new_email", current); err != nil || answer != nil {
			return answer, err
		}
		state := flow.EmailChangeState{ConfirmOld: c.o.ConfirmOld}
		if current == nil {
			state.ConfirmOld = flow.ConfirmOldNotify // no old address to confirm it
		}
		if err := c.d.Flows.Open(ctx, flow.NewFlow{ID: out.FlowID, Kind: flow.KindEmailChange, AccountID: in.Account.ID,
			ClientID: in.Current.ClientID, HandleHash: h[:], State: state, ExpiresAt: out.ExpiresAt}); err != nil {
			return nil, err
		}
		in.Details["flow_id"], in.Details["kind"] = out.FlowID.String(), string(flow.KindEmailChange)
		in.Details["confirm_old"] = string(state.ConfirmOld)
		if err := c.sendEmailLinks(ctx, in.Account, out, state, current, value); err != nil {
			return sendRefusal(err)
		}
		if state.ConfirmOld != flow.ConfirmOldNotify || current == nil {
			return nil, nil
		}
		skip, err := c.d.Notices.Send(ctx, in.Account, Notice{Purpose: message.NoticeEmailChangeRequested, To: current,
			Variables: map[string]any{"occurred_at": now.Format(time.RFC3339)}})
		if skip != "" {
			in.Details["notice_skipped"] = string(skip)
		}
		return nil, err
	})
	if err != nil {
		return ChangeStarted{}, err
	}
	return out, nil
}

// sendEmailLinks opens the links of the email change s of account a and sends them all or none:
// one to value, the new address, and with confirm_old required one to current, the old one.
func (c *IdentifierChange) sendEmailLinks(ctx context.Context, a account.Account, s ChangeStarted, state flow.EmailChangeState, current *account.Identifier, value string) error {
	email := identifier.Email{}
	ch, err := c.d.Challenges.OpenEmailChangeNew(ctx, s.FlowID, value)
	if err != nil {
		return err
	}
	out := []Addressed{{Type: email.Name(), Value: value, Channel: email.Channel(), Outgoing: Outgoing{Account: a, Challenge: ch}}}
	if state.ConfirmOld == flow.ConfirmOldRequired {
		if ch, err = c.d.Challenges.OpenEmailChangeOld(ctx, s.FlowID, *current); err != nil {
			return err
		}
		out = append(out, Addressed{Type: email.Name(), Value: current.Value, Channel: email.Channel(),
			Outgoing: Outgoing{Account: a, Challenge: ch, IdentifierID: current.ID}})
	}
	return c.d.Challenges.SendAll(ctx, out)
}

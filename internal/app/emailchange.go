package app

import (
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"time"

	"github.com/google/uuid"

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
	out, handle, err := c.newEmailChange()
	if err != nil {
		return ChangeStarted{}, fmt.Errorf("%s: %w", op, err)
	}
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
		in.Details["flow_id"], in.Details["kind"] = out.FlowID.String(), string(flow.KindEmailChange)
		in.Details["confirm_old"] = string(state.ConfirmOld)
		if err := c.openEmailChange(ctx, out, handle, in.Account, in.Current.ClientID, state, current, value); err != nil {
			return sendRefusal(err)
		}
		if state.ConfirmOld != flow.ConfirmOldNotify || current == nil {
			return nil, nil
		}
		skip, err := c.d.Notices.Send(ctx, in.Account, Notice{Purpose: message.NoticeEmailChangeRequested, To: current,
			Variables: map[string]any{"occurred_at": c.d.Clock.Now().Format(time.RFC3339)}})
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

// newEmailChange returns an email change to open now, with its handle's hash. Nobody receives the
// handle: the links confirm the change. LockFlow needs every flow to have one.
func (c *IdentifierChange) newEmailChange() (s ChangeStarted, handleHash []byte, err error) {
	handle, err := flow.NewHandle(c.d.Rand)
	if err != nil {
		return ChangeStarted{}, nil, err
	}
	h := sha256.Sum256(handle)
	return ChangeStarted{FlowID: c.d.IDs.New(), ExpiresAt: c.d.Clock.Now().Add(c.d.Challenges.rules.LinkTTL)}, h[:], nil
}

// openEmailChange opens the flow of the email change s of the locked account a, on the client
// clientID, in place of an open one. It opens the links and sends them all or none: one to value,
// the new address, and with confirm_old required one to current, the old one.
func (c *IdentifierChange) openEmailChange(ctx context.Context, s ChangeStarted, handleHash []byte, a account.Account,
	clientID string, state flow.EmailChangeState, current *account.Identifier, value string,
) error {
	if err := c.d.Flows.Open(ctx, flow.NewFlow{ID: s.FlowID, Kind: flow.KindEmailChange, AccountID: a.ID,
		ClientID: clientID, HandleHash: handleHash, State: state, ExpiresAt: s.ExpiresAt}); err != nil {
		return err
	}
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

// ConfirmEmailLink confirms a link of an email change (TDD-02 §7.1): Registration.ConfirmLink found
// f and found, unlocked, counted the attempt and checked the Origin. One transaction locks the
// account, the flow and its links (G-5) and consumes the link; once every address that must
// confirm has, it applies the change and completes the flow. The holder of a link has no session,
// so the account is checked here: only an active one's email changes, and with confirm_old
// required the address asked to confirm must still be its email. Otherwise, as for a link used
// meanwhile, the answer is CHALLENGE_CLOSED and nothing is written: the link works again if the
// account is reinstated before it expires. IDENTIFIER_TAKEN keeps the old email, uses the link and
// ends the flow. The event of a change that support started names the service that did (TDD-02 §7.2).
func (c *IdentifierChange) ConfirmEmailLink(ctx context.Context, f flow.Flow, found flow.ChallengeRecord, cmd ConfirmLink) (LinkConfirmed, error) {
	const op = auditEmailChangeConfirm
	entry := AuditEntry{AccountID: f.AccountID, ActorKind: ActorAnonymous, Action: op, IP: cmd.IP,
		Details: map[string]any{"purpose": string(found.Purpose)}}
	entry.withFlow(f)
	if s, ok := f.State.(flow.EmailChangeState); ok && s.StartedBy != nil { // set once, when the flow opens
		entry.Details["confirm_old"] = string(s.ConfirmOld)
	}
	out := LinkConfirmed{Purpose: found.Purpose, FlowID: f.ID}
	var answer error
	err := c.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		a, lf, links, refusal, err := c.lockEmailChange(ctx, f, found.ID)
		if err != nil {
			return err
		} else if refusal != nil {
			answer = refusal
			return errRefused
		}
		if ok, err := c.d.Flows.CloseChallenge(ctx, found.ID, true); err != nil {
			return err
		} else if !ok {
			answer = challengeClosed()
			return errRefused
		}
		state, _ := lf.State.(flow.EmailChangeState)
		if found.Purpose == flow.PurposeEmailChangeOld {
			state.OldConfirmed = true
		} else {
			state.NewConfirmed = true
		}
		if err := c.d.Flows.Update(ctx, lf.ID, state, lf.Attempts); err != nil {
			return err
		}
		details := map[string]any{"complete": state.Met()}
		if state.Met() {
			value, err := c.d.Flows.ChallengeTarget(ctx, links[flow.PurposeEmailChangeNew].ID)
			if err != nil {
				return err
			}
			actor := AccountActor(a.ID)
			if by := state.StartedBy; by != nil {
				actor = ServiceActor(ServiceCaller{ID: by.ID, Actor: by.OnBehalfOf})
			}
			// A taken value commits: the link is used and the flow ended.
			if answer, err = c.finish(ctx, a, lf, (identifier.Email{}).Name(), value, actor, details); err != nil || answer != nil {
				return err
			}
			out.Complete = true
		}
		e := entry // the holder of a link acts for the account
		e.Outcome, e.ActorKind, e.ActorID = OutcomeSuccess, ActorAccount, a.ID.String()
		e.Details = maps.Clone(entry.Details)
		maps.Copy(e.Details, details)
		return c.d.Audit.Write(ctx, e)
	})
	if err != nil && err != errRefused { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		return LinkConfirmed{}, fmt.Errorf("%s: %w", op, err)
	}
	if answer != nil {
		return LinkConfirmed{}, refuse(ctx, c.d.Audit, c.d.Logger, entry, op, answer)
	}
	return out, nil
}

// lockEmailChange locks the account, the flow f and its links, returned by purpose, and decides
// whether the link linkID may still be confirmed: refusal is CHALLENGE_CLOSED when not.
func (c *IdentifierChange) lockEmailChange(ctx context.Context, f flow.Flow, linkID uuid.UUID) (a account.Account, lf flow.Flow, links map[flow.Purpose]flow.ChallengeRecord, refusal, err error) {
	none := func(err error) (account.Account, flow.Flow, map[flow.Purpose]flow.ChallengeRecord, error, error) {
		if err == nil || hasCode(err, domain.CodeNotFound, domain.CodeChallengeClosed) {
			return account.Account{}, flow.Flow{}, nil, challengeClosed(), nil
		}
		return account.Account{}, flow.Flow{}, nil, nil, err
	}
	if a, err = c.d.Accounts.GetForUpdate(ctx, f.AccountID); err != nil {
		return none(err)
	}
	if a.Status != account.StatusActive {
		return none(nil)
	}
	if lf, err = c.d.Flows.LockFlow(ctx, f); err != nil {
		return none(err)
	}
	state, ok := lf.State.(flow.EmailChangeState)
	if !ok {
		return none(nil)
	}
	challenges, err := c.d.Flows.LockChallenges(ctx, lf.ID)
	if err != nil {
		return none(err)
	}
	open := false
	links = map[flow.Purpose]flow.ChallengeRecord{}
	for _, ch := range challenges {
		links[ch.Purpose] = ch
		open = open || (ch.ID == linkID && ch.End(c.d.Clock.Now()) == flow.EndOpen)
	}
	if !open {
		return none(nil)
	}
	if state.ConfirmOld == flow.ConfirmOldRequired {
		current, err := c.current(ctx, a.ID, (identifier.Email{}).Name())
		if err != nil {
			return none(err)
		}
		if asked := links[flow.PurposeEmailChangeOld].IdentifierID; current == nil || asked == nil || current.ID != *asked {
			return none(nil)
		}
	}
	return a, lf, links, nil, nil
}

package app

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// auditResetMFA is the audit action of an MFA reset.
const auditResetMFA = "account.reset_mfa"

// mfaChangeReset is the notice_mfa_changed change of a reset (TDD-06 §7).
const mfaChangeReset = "reset"

// ResetMFA erases the second factor of an account whose owner lost it with the recovery codes
// (POST /v1/accounts/{accountId}/mfa/reset, TDD-03 §6, SDD D-8). The product's support has proved who
// they are. It cancels the open sign-ins and replacements (mfa_reset), so that no factor returns,
// revokes every session, sends the notice and emits account.mfa_reset, which implies the
// revocation. A pending or deleted account is STATUS_TRANSITION_INVALID.
//
// Without a confirmed factor nothing is reset: no session is revoked, and nothing is sent or
// emitted. The erasure and the cancellations still run, since an enrolment begun before the reset
// must not finish after it.
func (c *AccountControl) ResetMFA(ctx context.Context, w ServiceWrite, accountID uuid.UUID, render RenderEmpty) (IdempotentResponse, error) {
	return c.writes.run(ctx, w, auditResetMFA, accountID, func(ctx context.Context) error {
		a, err := c.d.Accounts.GetForUpdate(ctx, accountID)
		if err != nil {
			return err
		}
		if a.Status == account.StatusPending || a.Status == account.StatusDeleted {
			return &domain.Error{Code: domain.CodeStatusTransitionInvalid,
				Detail: "the second factor of a " + string(a.Status) + " account cannot be reset"}
		}
		had, err := confirmedTOTP(ctx, c.d.Accounts, a.ID)
		if err != nil {
			return err
		}
		if err := eraseMFA(ctx, c.d.Accounts, c.d.Flows, a.ID, flow.CloseMFAReset); err != nil {
			return err
		}
		details := map[string]any{"changed": had}
		if had {
			if err := c.tellReset(ctx, w, a, details); err != nil {
				return err
			}
		}
		return c.d.Audit.Write(ctx, w.entry(auditResetMFA, a.ID, details))
	}, render)
}

// tellReset revokes every session of the account whose factor was just erased, emits the event and
// sends the notice. What it did goes into details, for the audit.
func (c *AccountControl) tellReset(ctx context.Context, w ServiceWrite, a account.Account, details map[string]any) error {
	revoked, err := c.d.Sessions.RevokeAll(ctx, a.ID, session.RevokeMFAReset)
	if err != nil {
		return err
	}
	details["sessions_revoked"] = revoked
	if err := c.d.Outbox.Event(ctx, EventMFAReset, a.ID, MFAReset{AccountID: a.ID, Actor: ServiceActor(w.Caller)}); err != nil {
		return err
	}
	skip, err := c.d.Notices.Send(ctx, a, Notice{Purpose: message.NoticeMFAChanged, Variables: map[string]any{
		"change": mfaChangeReset, "occurred_at": c.d.Clock.Now().Format(time.RFC3339)}})
	if skip != "" {
		details["notice_skipped"] = string(skip)
	}
	return err
}

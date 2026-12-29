package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// auditSupportChange is the audit action of starting an identifier change for support.
const auditSupportChange = "identifier_change.start_support"

// SupportChange starts an email change for an account whose owner lost the old mailbox
// (POST /v1/accounts/{accountId}/identifier-changes, TDD-02 §7.2, SDD D-11): the product's support
// has proved who they are. It opens the email change of IdentifierChange, whose ports it uses, with
// confirm_old support, so that the new address alone confirms, by the public link endpoint
// (IdentifierChange.ConfirmEmailLink).
type SupportChange struct {
	change *IdentifierChange
	writes serviceWrites
}

// NewSupportChange returns the use case over c, a built IdentifierChange, or an error.
func NewSupportChange(c *IdentifierChange, idem *Idempotency) (*SupportChange, error) {
	if c == nil || c.d.Audit == nil || idem == nil {
		return nil, errors.New("support change: missing the identifier changes or Idempotency")
	}
	return &SupportChange{change: c, writes: serviceWrites{idem: idem, audit: c.d.Audit, logger: c.d.Logger}}, nil
}

// StartSupportChange asks to change the account's identifier of type Type to Value, as typed. The
// link opens on the site of the client ClientID. It formats and logs without the value.
type StartSupportChange struct {
	AccountID uuid.UUID
	ClientID  string
	Type      string
	Value     string
}

// String describes the command without its value.
func (c StartSupportChange) String() string {
	return fmt.Sprintf("StartSupportChange{account: %s, client: %s}", c.AccountID, c.ClientID)
}

// GoString is String.
func (c StartSupportChange) GoString() string { return c.String() }

// Format writes String for every verb.
func (c StartSupportChange) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c StartSupportChange) LogValue() slog.Value { return slog.StringValue(c.String()) }

// RenderChange turns a started change, or the refusal, into the response to store and send.
type RenderChange func(ChangeStarted, error) (IdempotentResponse, error)

// Start starts the change and renders its flow; nobody receives its handle. Only an active
// account's email can change (STATUS_TRANSITION_INVALID), as the link of any other would not
// apply. It replaces an open email change. A send that L-7 or L-9 refuses is a 429 that rolls
// everything back, that replacement included, and leaves the key free. Every verified identifier of
// the account gets the email_change_requested notice, by its own channel: the old address, which
// may not be lost after all, and the phone, which reaches the owner when it is.
func (s *SupportChange) Start(ctx context.Context, w ServiceWrite, cmd StartSupportChange, render RenderChange) (IdempotentResponse, error) {
	var out ChangeStarted
	return s.writes.run(ctx, w, auditSupportChange, cmd.AccountID, func(ctx context.Context) (err error) {
		out, err = s.start(ctx, w, cmd)
		return err
	}, func(err error) (IdempotentResponse, error) { return render(out, err) })
}

func (s *SupportChange) start(ctx context.Context, w ServiceWrite, cmd StartSupportChange) (ChangeStarted, error) {
	c, email := s.change, identifier.Email{}
	links, known := c.o.LinkClients[cmd.ClientID]
	switch {
	case !known:
		return ChangeStarted{}, invalidField("client_id", domain.FieldUnknown)
	case !links:
		return ChangeStarted{}, invalidField("client_id", domain.FieldNotAllowed)
	case cmd.Type != email.Name():
		return ChangeStarted{}, invalidField("identifier.type", domain.FieldNotAllowed)
	}
	value, err := c.d.Registry.Normalise(cmd.Type, cmd.Value)
	if err != nil {
		return ChangeStarted{}, err
	}
	a, err := c.d.Accounts.GetForUpdate(ctx, cmd.AccountID)
	if err != nil {
		return ChangeStarted{}, err
	}
	if a.Status != account.StatusActive {
		return ChangeStarted{}, &domain.Error{Code: domain.CodeStatusTransitionInvalid,
			Detail: "the email of a " + string(a.Status) + " account cannot change"}
	}
	held, err := c.d.Accounts.Identifiers(ctx, a.ID)
	if err != nil {
		return ChangeStarted{}, err
	}
	current := ofType(held, email.Name())
	if answer, err := c.available(ctx, email.Name(), value, "identifier.value", current); err != nil {
		return ChangeStarted{}, err
	} else if answer != nil {
		return ChangeStarted{}, answer
	}
	out, handle, err := c.newEmailChange()
	if err != nil {
		return ChangeStarted{}, err
	}
	state := flow.EmailChangeState{ConfirmOld: flow.ConfirmOldSupport,
		StartedBy: &flow.StartedBy{ID: w.Caller.ID, OnBehalfOf: w.Caller.Actor}}
	if err := c.openEmailChange(ctx, out, handle, a, cmd.ClientID, state, current, value); err != nil {
		return ChangeStarted{}, err
	}
	told, skip, err := c.d.Notices.SendEach(ctx, a, Notice{Purpose: message.NoticeEmailChangeRequested,
		Variables: map[string]any{"occurred_at": c.d.Clock.Now().Format(time.RFC3339)}}, held)
	if err != nil {
		return ChangeStarted{}, err
	}
	details := map[string]any{"flow_id": out.FlowID.String(), "kind": string(flow.KindEmailChange),
		"confirm_old": string(state.ConfirmOld), "client_id": cmd.ClientID, "notices": told}
	if skip != "" {
		details["notice_skipped"] = string(skip)
	}
	return out, c.d.Audit.Write(ctx, w.entry(auditSupportChange, a.ID, details))
}

package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
)

// IdentifierChangeDeps are the ports the identifier changes use. Every field is required.
type IdentifierChangeDeps struct {
	Reauth     *Reauthentication
	UnitOfWork UnitOfWork
	Savepoints Savepoints
	Accounts   Accounts
	Flows      Flows
	Challenges *Challenges
	Factors    *SecondFactor
	Notices    *Notices
	Outbox     OutboxWriter
	Audit      AuditWriter
	Registry   *identifier.Registry
	Limits     *RateLimits
	MAC        MAC
	IDs        IDGenerator
	Clock      Clock
	Rand       io.Reader // crypto/rand.Reader outside tests
	Logger     *slog.Logger
}

// missing returns the names of the fields of d that are nil.
func (d IdentifierChangeDeps) missing() []string {
	var out []string
	for _, f := range []struct {
		name string
		nil  bool
	}{
		{"Reauth", d.Reauth == nil}, {"UnitOfWork", d.UnitOfWork == nil}, {"Savepoints", d.Savepoints == nil},
		{"Accounts", d.Accounts == nil}, {"Flows", d.Flows == nil}, {"Challenges", d.Challenges == nil},
		{"Factors", d.Factors == nil}, {"Notices", d.Notices == nil}, {"Outbox", d.Outbox == nil},
		{"Audit", d.Audit == nil}, {"Registry", d.Registry == nil}, {"Limits", d.Limits == nil},
		{"MAC", d.MAC == nil}, {"IDs", d.IDs == nil}, {"Clock", d.Clock == nil}, {"Rand", d.Rand == nil},
		{"Logger", d.Logger == nil},
	} {
		if f.nil {
			out = append(out, f.name)
		}
	}
	return out
}

// IdentifierChangeOptions are the identifier-change settings from configuration. An email change
// lives as long as its links, the challenges' LinkTTL.
type IdentifierChangeOptions struct {
	// ConfirmOld is identifier_changes.confirm_old_email: required or notify.
	ConfirmOld flow.ConfirmOld
	// PhoneFlowTTL is flows.phone_change_ttl; above 0.
	PhoneFlowTTL time.Duration
	// LinkClients are the clients, each with whether it has a link_base_url: only through one that has
	// can a link go out.
	LinkClients map[string]bool
}

// IdentifierChange changes the email or the phone of an account, or adds the one it has none of
// (TDD-02 §7, SDD D-11). Its holder starts a change with a reauthentication, or support
// starts an email change for them (SupportChange); it applies once the addresses that must confirm it have, under the index that keeps a verified value to one
// account (I-1). No address, handle, code or token goes into an error, an event, an audit entry or a
// log (G-6).
type IdentifierChange struct {
	d IdentifierChangeDeps
	o IdentifierChangeOptions
}

// NewIdentifierChange returns the identifier changes, or an error naming the missing dependencies
// or the bad option. It keeps its own copy of the options' clients.
func NewIdentifierChange(d IdentifierChangeDeps, o IdentifierChangeOptions) (*IdentifierChange, error) {
	if m := d.missing(); len(m) > 0 {
		return nil, fmt.Errorf("identifier change: missing %s", strings.Join(m, ", "))
	}
	if o.ConfirmOld != flow.ConfirmOldRequired && o.ConfirmOld != flow.ConfirmOldNotify {
		return nil, fmt.Errorf("identifier change: the old email must be required or notify, not %q", o.ConfirmOld)
	}
	if o.PhoneFlowTTL <= 0 {
		return nil, errors.New("identifier change: the phone change's lifetime must be above 0")
	}
	o.LinkClients = maps.Clone(o.LinkClients)
	return &IdentifierChange{d: d, o: o}, nil
}

// The audit actions of the identifier changes.
const (
	auditEmailChangeStart   = "email_change.start"
	auditEmailChangeConfirm = "email_change.confirm"
	auditPhoneChangeStart   = "phone_change.start"
	auditPhoneChangeVerify  = "phone_change.verify"
	auditPhoneChangeResend  = "phone_change.resend"
)

// StartChange starts a change of the caller's email or phone to NewValue, as typed
// (POST /v1/me/email-changes, /v1/me/phone-changes). It formats and logs without its values.
type StartChange struct {
	Proof    ReauthProof
	NewValue string
	Meta     RequestMeta
}

// String names the command only.
func (StartChange) String() string { return "StartChange{}" }

// GoString is String.
func (c StartChange) GoString() string { return c.String() }

// Format writes String for every verb.
func (c StartChange) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c StartChange) LogValue() slog.Value { return slog.StringValue(c.String()) }

// ChangeStarted is a started change: its flow, when it expires, and for a phone change the handle
// (returned once, stored as its SHA-256); an email change is confirmed by its links and has none.
// It formats and logs as its flow only.
type ChangeStarted struct {
	FlowID    uuid.UUID
	Handle    flow.Secret
	ExpiresAt time.Time
}

// String describes the change by its flow.
func (c ChangeStarted) String() string { return fmt.Sprintf("ChangeStarted{flow: %s}", c.FlowID) }

// GoString is String.
func (c ChangeStarted) GoString() string { return c.String() }

// Format writes String for every verb.
func (c ChangeStarted) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c ChangeStarted) LogValue() slog.Value { return slog.StringValue(c.String()) }

// callerEntry is an audit entry of op by the caller's account, through its session's client.
func callerEntry(cur CurrentSession, m RequestMeta, op string) AuditEntry {
	return AuditEntry{AccountID: cur.AccountID, ActorKind: ActorAccount, ActorID: cur.AccountID.String(),
		Action: op, Outcome: OutcomeSuccess, ClientID: cur.ClientID, IP: m.IP, Details: map[string]any{}}
}

// newValue is what a start checks before the password (TDD-02 §7.1 step 1), so that none of it
// tells whether the password is right: the Origin, the value's normal form under the policy, and
// L-8 for each of the messages it will send. The per-IP refusal is returned with audited false.
func (c *IdentifierChange) newValue(ctx context.Context, cur CurrentSession, cmd StartChange, idType string, messages int) (value string, audited bool, err error) {
	if err := c.d.Reauth.checkOrigin(cur, cmd.Meta); err != nil {
		return "", true, err
	}
	if value, err = c.d.Registry.Normalise(idType, cmd.NewValue); err != nil {
		return "", true, err
	}
	for range messages {
		if err := c.d.Limits.CheckIP(ctx, RuleSendIP, cmd.Meta.IP); err != nil {
			return "", false, err
		}
	}
	return value, true, nil
}

// available decides whether the account a may take value as its identifier of type idType: it must
// differ from current, the one it has (nil for none), VALIDATION_FAILED on field otherwise, and no
// other account may hold it verified (IDENTIFIER_TAKEN). A change by the account calls it only once
// the reauthentication has passed: earlier, the answer would tell that the password was right. One
// by support has no password to protect. The index decides again when the change applies.
func (c *IdentifierChange) available(ctx context.Context, idType, value, field string, current *account.Identifier) (answer, err error) {
	if current != nil && current.Value == value {
		return invalidField(field, domain.FieldNotAllowed), nil
	}
	switch _, err := c.d.Accounts.FindVerified(ctx, idType, value); {
	case err == nil:
		return &domain.Error{Code: domain.CodeIdentifierTaken, Detail: "The identifier belongs to another account."}, nil
	case hasCode(err, domain.CodeNotFound):
		return nil, nil
	default:
		return nil, err
	}
}

// current returns the account's current identifier of type idType, nil when it has none.
func (c *IdentifierChange) current(ctx context.Context, accountID uuid.UUID, idType string) (*account.Identifier, error) {
	ids, err := c.d.Accounts.Identifiers(ctx, accountID)
	if err != nil {
		return nil, err
	}
	return ofType(ids, idType), nil
}

// ofType returns the identifier of type idType among ids, an account's current ones; nil for none.
func ofType(ids []account.Identifier, idType string) *account.Identifier {
	for i := range ids {
		if ids[i].Type == idType {
			return &ids[i]
		}
	}
	return nil
}

// sendRefusal separates a send that the per-address limits or the SMS budget refused, which rolls the step back, from a
// failure.
func sendRefusal(err error) (answer, failure error) {
	if refusedSend(err) {
		return err, nil
	}
	return nil, err
}

// finish applies the change that the locked, open flow f confirmed and completes f. When another
// account has taken the value meanwhile, answer is IDENTIFIER_TAKEN: f is cancelled, the account
// keeps its old identifier, and the caller commits. What changed goes into details, for the audit.
// It does not ask who started or confirmed the change: actor is who the event names, and when that is
// a service, every address of the account is told.
func (c *IdentifierChange) finish(ctx context.Context, a account.Account, f flow.Flow, idType, value string, actor EventActor, details map[string]any) (answer, err error) {
	answer, err = c.apply(ctx, a, idType, value, actor, details)
	if err != nil {
		return nil, err
	}
	if answer != nil {
		return answer, c.d.Flows.Cancel(ctx, f.ID, flow.CloseIdentifierTaken)
	}
	return nil, c.d.Flows.Complete(ctx, f.ID)
}

// apply makes value the verified, current identifier of type idType of the locked account a: it
// retires the old one, if any, cancels the open sign-ins (one may have passed a code sent to the
// old address, SDD D-11), emits account.identifier_changed and sends the notice. The unique
// index decides whether another account holds the value (I-1); IDENTIFIER_TAKEN undoes the
// retirement alone, under a savepoint, so the transaction goes on with the old one current.
func (c *IdentifierChange) apply(ctx context.Context, a account.Account, idType, value string, actor EventActor, details map[string]any) (answer, err error) {
	held, err := c.d.Accounts.Identifiers(ctx, a.ID)
	if err != nil {
		return nil, err
	}
	old := ofType(held, idType)
	data := IdentifierChanged{AccountID: a.ID, IdentifierType: idType, IdentifierID: c.d.IDs.New(), Actor: actor}
	err = c.d.Savepoints.Savepoint(ctx, func(ctx context.Context) error {
		if old != nil { // first: one current identifier per type (I-2)
			if err := c.d.Accounts.RetireIdentifier(ctx, old.ID); err != nil {
				return err
			}
		}
		return c.d.Accounts.AddIdentifier(ctx, a.ID, account.NewIdentifier{ID: data.IdentifierID, Type: idType, Value: value, Verified: true})
	})
	switch {
	case errors.Is(err, ErrSavepointRollback):
		// A store failure, whatever the insertion returned: naming its refusal in text alone keeps it
		// from being answered as IDENTIFIER_TAKEN, unlogged.
		return nil, fmt.Errorf("apply identifier change: %w: %s", ErrSavepointRollback, err.Error())
	case hasCode(err, domain.CodeIdentifierTaken):
		return err, nil
	case err != nil:
		return nil, err
	}
	details["identifier_type"], details["identifier_id"] = idType, data.IdentifierID.String()
	if old != nil {
		data.PreviousIdentifierID = &old.ID
		details["previous_identifier_id"] = old.ID.String()
	}
	if _, err := c.d.Flows.CancelOpen(ctx, a.ID, flow.KindSignIn, flow.CloseIdentifierChanged); err != nil {
		return nil, err
	}
	if err := c.d.Outbox.Event(ctx, EventIdentifierChanged, a.ID, data); err != nil {
		return nil, err
	}
	if actor.Kind == ActorService {
		// Support's word stands behind the change, so every address the account had is told: the old
		// one, now retired, and the others (TDD-02 §7.2).
		told, skip, err := c.d.Notices.SendEach(ctx, a, c.changedNotice(idType), held)
		details["notices"] = told
		if skip != "" {
			details["notice_skipped"] = string(skip)
		}
		return nil, err
	}
	skip, err := c.notifyChanged(ctx, a, idType, old)
	if skip != "" {
		details["notice_skipped"] = string(skip)
	}
	return nil, err
}

// changedNotice is the identifier_changed notice of a change of type idType, now.
func (c *IdentifierChange) changedNotice(idType string) Notice {
	return Notice{Purpose: message.NoticeIdentifierChanged,
		Variables: map[string]any{"type": idType, "occurred_at": c.d.Clock.Now().Format(time.RFC3339)}}
}

// notifyChanged sends the identifier_changed notice (TDD-06 §7): an email change's to the old
// address, a phone change's to the account's email. A deployment with no email type tells the old
// phone. With no old address, there is nobody to tell but the one who just confirmed the new one.
func (c *IdentifierChange) notifyChanged(ctx context.Context, a account.Account, idType string, old *account.Identifier) (NoticeSkip, error) {
	email := (identifier.Email{}).Name()
	n := c.changedNotice(idType)
	if _, hasEmail := c.d.Registry.Type(email); idType == email || !hasEmail {
		if old == nil {
			return NoticeNoRecipient, nil
		}
		n.To = old
	}
	return c.d.Notices.Send(ctx, a, n)
}

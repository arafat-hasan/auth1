package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"strings"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/mfa"
)

// TOTPLabel is mfa.totp.label: what names the account in an authenticator app (TDD-03 §4.1).
type TOTPLabel string

// The labels.
const (
	TOTPLabelEmail       TOTPLabel = "email"        // the account's verified email
	TOTPLabelDisplayName TOTPLabel = "display_name" // the account's display name
	TOTPLabelNone        TOTPLabel = "none"         // the issuer alone
)

// labelType is the identifier type the email label reads.
const labelType = "email"

// The audit actions of forced enrolment.
const (
	auditEnrolmentStart = "sign_in.enrolment_start"
	auditMFAEnrol       = "mfa.enrol"
)

// EnrolmentDeps are the ports and components forced enrolment uses. Every field is required.
type EnrolmentDeps struct {
	UnitOfWork UnitOfWork
	Accounts   Accounts
	Flows      Flows
	Factors    *SecondFactor
	SignIn     *SignIn
	Outbox     OutboxWriter
	Notices    *Notices
	MAC        MAC
	Audit      AuditWriter
	Limits     *RateLimits
	IDs        IDGenerator
	Clock      Clock
	Rand       io.Reader // crypto/rand.Reader outside tests
	Logger     *slog.Logger
}

// missing returns the names of the fields of d that are nil.
func (d EnrolmentDeps) missing() []string {
	fields := []struct {
		name string
		nil  bool
	}{
		{"UnitOfWork", d.UnitOfWork == nil}, {"Accounts", d.Accounts == nil}, {"Flows", d.Flows == nil},
		{"Factors", d.Factors == nil}, {"SignIn", d.SignIn == nil}, {"Outbox", d.Outbox == nil},
		{"Notices", d.Notices == nil}, {"MAC", d.MAC == nil}, {"Audit", d.Audit == nil}, {"Limits", d.Limits == nil},
		{"IDs", d.IDs == nil}, {"Clock", d.Clock == nil}, {"Rand", d.Rand == nil}, {"Logger", d.Logger == nil},
	}
	var out []string
	for _, f := range fields {
		if f.nil {
			out = append(out, f.name)
		}
	}
	return out
}

// EnrolmentOptions are the enrolment settings from configuration.
type EnrolmentOptions struct {
	// Issuer is mfa.totp.issuer: not empty.
	Issuer string
	// Label is mfa.totp.label.
	Label TOTPLabel
	// RecoveryCodes is mfa.recovery_codes: how many codes a batch holds; at least 1.
	RecoveryCodes int
}

// Enrolment is forced TOTP enrolment inside a sign-in on a client with mfa: required
// (TDD-03 §4.1): Start draws a secret and stores it unconfirmed; Confirm verifies a first code
// against it, confirms it, creates the recovery codes and completes the sign-in through
// SignIn.Complete, all in one transaction. Secrets are drawn before any transaction and nothing is
// sent before commit (G-4); locks are taken account, then flow (G-5). No secret, URI, code or
// recovery code goes into an error, an event, an audit entry or a log (G-6).
type Enrolment struct {
	d EnrolmentDeps
	o EnrolmentOptions
}

// NewEnrolment returns forced enrolment, or an error naming the missing dependencies or the bad
// option.
func NewEnrolment(d EnrolmentDeps, o EnrolmentOptions) (*Enrolment, error) {
	if m := d.missing(); len(m) > 0 {
		return nil, fmt.Errorf("enrolment: missing %s", strings.Join(m, ", "))
	}
	if o.Issuer == "" {
		return nil, errors.New("enrolment: the TOTP issuer is empty")
	}
	switch o.Label {
	case TOTPLabelEmail, TOTPLabelDisplayName, TOTPLabelNone:
	default:
		return nil, fmt.Errorf("enrolment: the TOTP label %q is not email, display_name or none", o.Label)
	}
	if o.RecoveryCodes < 1 {
		return nil, errors.New("enrolment: a batch needs at least one recovery code")
	}
	return &Enrolment{d: d, o: o}, nil
}

// StartEnrolment starts forced enrolment (POST /v1/sessions/mfa/enrolment). It formats and logs
// without its handle.
type StartEnrolment struct {
	Handle flow.Secret
	IP     netip.Addr
}

// String describes the request without its handle.
func (StartEnrolment) String() string { return "StartEnrolment{}" }

// GoString is String.
func (c StartEnrolment) GoString() string { return c.String() }

// Format writes String for every verb.
func (c StartEnrolment) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c StartEnrolment) LogValue() slog.Value { return slog.StringValue(c.String()) }

// TOTPSetup is a new TOTP secret to enrol in an authenticator: base32, and as an otpauth:// URI.
// It formats and logs as neither.
type TOTPSetup struct {
	Secret string
	URI    string
}

// String describes the setup without the secret or the URI.
func (TOTPSetup) String() string { return "TOTPSetup{…}" }

// GoString is String.
func (s TOTPSetup) GoString() string { return s.String() }

// Format writes String for every verb.
func (s TOTPSetup) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

// LogValue implements slog.LogValuer with String.
func (s TOTPSetup) LogValue() slog.Value { return slog.StringValue(s.String()) }

// Start starts forced enrolment (TDD-03 §4.1 step 1) on the sign_in flow under the handle, which
// must be open at step enrolment, else CHALLENGE_CLOSED (I-20). It draws a 160-bit secret, then
// one transaction locks the account and the flow and stores the secret as the account's
// unconfirmed factor, replacing an earlier unconfirmed one; a factor confirmed meanwhile is
// CHALLENGE_CLOSED. It answers the secret and its otpauth:// URI.
func (e *Enrolment) Start(ctx context.Context, cmd StartEnrolment) (TOTPSetup, error) {
	const op = "start enrolment"
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditEnrolmentStart, IP: cmd.IP, Details: map[string]any{}}
	f, err := e.find(ctx, cmd.Handle)
	if err != nil {
		return TOTPSetup{}, e.fail(ctx, entry, op, err)
	}
	entry.withFlow(f)
	entry.AccountID = f.AccountID
	secret, err := mfa.NewSecret(e.d.Rand)
	if err != nil {
		return TOTPSetup{}, fmt.Errorf("%s: %w", op, err)
	}
	defer clear(secret)
	var (
		label  string
		answer error
	)
	err = e.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		la, _, miss, err := e.lock(ctx, f)
		if err != nil || miss != nil {
			return errors.Join(err, miss)
		}
		started, err := e.d.Accounts.StartTOTP(ctx, la.ID, secret)
		if err != nil {
			return err
		}
		if !started {
			return challengeClosed() // confirmed since the flow opened: it now asks for the factor
		}
		if label, err = e.label(ctx, la); err != nil {
			return err
		}
		return e.success(ctx, entry, la.ID)
	})
	err, answer = refusal(err)
	if err := e.settle(ctx, entry, op, err, answer); err != nil {
		return TOTPSetup{}, err
	}
	return TOTPSetup{Secret: mfa.EncodeSecret(secret), URI: mfa.URI(e.o.Issuer, label, secret)}, nil
}

// find finds the open sign_in flow at step enrolment under handle; any other flow is the same
// CHALLENGE_CLOSED as none (I-20).
func (e *Enrolment) find(ctx context.Context, handle flow.Secret) (flow.Flow, error) {
	h := sha256.Sum256(handle)
	f, err := e.d.Flows.FindByHandle(ctx, h[:])
	if err != nil {
		return flow.Flow{}, err
	}
	if st, ok := f.State.(flow.SignInState); f.Kind != flow.KindSignIn || !ok || st.Step != flow.StepEnrolment {
		return flow.Flow{}, challengeClosed()
	}
	return f, nil
}

// lock locks f's account, then f (G-5). A flow or account gone since it was found is the answer
// CHALLENGE_CLOSED; err is a failure of the stores.
func (e *Enrolment) lock(ctx context.Context, f flow.Flow) (la account.Account, lf flow.Flow, answer, err error) {
	la, err = e.d.Accounts.GetForUpdate(ctx, f.AccountID)
	if hasCode(err, domain.CodeNotFound) {
		return account.Account{}, flow.Flow{}, challengeClosed(), nil
	} else if err != nil {
		return account.Account{}, flow.Flow{}, nil, err
	}
	lf, err = e.d.Flows.LockFlow(ctx, f)
	if hasCode(err, domain.CodeChallengeClosed) {
		return account.Account{}, flow.Flow{}, challengeClosed(), nil
	} else if err != nil {
		return account.Account{}, flow.Flow{}, nil, err
	}
	return la, lf, nil, nil
}

// label is the URI's label for the account: its verified email, its display name, or none;
// none too for the email label when the account has no verified email.
func (e *Enrolment) label(ctx context.Context, a account.Account) (string, error) {
	switch e.o.Label {
	case TOTPLabelDisplayName:
		return a.DisplayName, nil
	case TOTPLabelEmail:
		ids, err := e.d.Accounts.Identifiers(ctx, a.ID)
		if err != nil {
			return "", err
		}
		for _, id := range ids {
			if id.Type == labelType && id.VerifiedAt != nil {
				return id.Value, nil
			}
		}
	}
	return "", nil
}

// success writes e as a success about the account, in the transaction: the holder of the handle
// acts for the account.
func (e *Enrolment) success(ctx context.Context, entry AuditEntry, accountID uuid.UUID) error {
	entry.Outcome, entry.ActorKind, entry.ActorID = OutcomeSuccess, ActorAccount, accountID.String()
	return e.d.Audit.Write(ctx, entry)
}

// refusal separates a refusal returned from a transaction, which rolled it back, from a failure:
// a *domain.Error becomes the answer.
func refusal(err error) (failure, answer error) {
	var de *domain.Error
	if errors.As(err, &de) {
		return nil, de
	}
	return err, nil
}

// fail audits a refusal outside any transaction, as SignIn.fail does.
func (e *Enrolment) fail(ctx context.Context, entry AuditEntry, op string, err error) error {
	return e.d.SignIn.fail(ctx, entry, op, err)
}

// settle ends a step after its transaction, as SignIn.settle does.
func (e *Enrolment) settle(ctx context.Context, entry AuditEntry, op string, err, answer error) error {
	return e.d.SignIn.settle(ctx, entry, op, err, answer)
}

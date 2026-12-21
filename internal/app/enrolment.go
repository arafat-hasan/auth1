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
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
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
	Origin string // the request's Origin header, empty when absent (TDD-04 §4.2)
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
		return TOTPSetup{}, e.missed(ctx, entry, op, err)
	}
	entry.withFlow(f)
	entry.AccountID = f.AccountID
	if err := e.d.SignIn.o.Origins.Check(f.ClientID, cmd.Origin); err != nil {
		return TOTPSetup{}, e.fail(ctx, entry, op, err)
	}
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
		if err != nil {
			return err
		}
		if miss != nil {
			answer = miss
			return errRefused
		}
		started, err := e.d.Accounts.StartTOTP(ctx, la.ID, secret)
		if err != nil {
			return err
		}
		if !started {
			answer = challengeClosed() // confirmed since the flow opened: it now asks for the factor
			return errRefused
		}
		if label, err = e.label(ctx, la); err != nil {
			return err
		}
		return e.success(ctx, entry, la.ID)
	})
	if err == errRefused { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		err = nil
	}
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
	if !atEnrolment(f) {
		return flow.Flow{}, challengeClosed()
	}
	return f, nil
}

// atEnrolment reports whether f is a sign_in flow at step enrolment.
func atEnrolment(f flow.Flow) bool {
	st, ok := f.State.(flow.SignInState)
	return f.Kind == flow.KindSignIn && ok && st.Step == flow.StepEnrolment
}

// missed answers a lookup that found no flow at enrolment: CHALLENGE_CLOSED is a refusal, audited
// outside any transaction; any other error is a failure of the stores, wrapped and not audited.
func (e *Enrolment) missed(ctx context.Context, entry AuditEntry, op string, err error) error {
	if hasCode(err, domain.CodeChallengeClosed) {
		return e.fail(ctx, entry, op, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

// lock locks f's account, then f (G-5). A flow or account gone since it was found, or a flow no
// longer at step enrolment, is the answer CHALLENGE_CLOSED; err is a failure of the stores.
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
	if !atEnrolment(lf) {
		return account.Account{}, flow.Flow{}, challengeClosed(), nil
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

// fail audits a refusal outside any transaction, as SignIn.fail does.
func (e *Enrolment) fail(ctx context.Context, entry AuditEntry, op string, err error) error {
	return e.d.SignIn.fail(ctx, entry, op, err)
}

// settle ends a step after its transaction, as SignIn.settle does.
func (e *Enrolment) settle(ctx context.Context, entry AuditEntry, op string, err, answer error) error {
	return e.d.SignIn.settle(ctx, entry, op, err, answer)
}

// ConfirmEnrolment confirms forced enrolment with a first code
// (POST /v1/sessions/mfa/enrolment/confirm). It formats and logs without its handle or code.
type ConfirmEnrolment struct {
	Handle flow.Secret
	Code   flow.Secret
	Origin string // the request's Origin header, empty when absent (TDD-04 §4.2)
	IP     netip.Addr
}

// String describes the request without its secrets.
func (ConfirmEnrolment) String() string { return "ConfirmEnrolment{}" }

// GoString is String.
func (c ConfirmEnrolment) GoString() string { return c.String() }

// Format writes String for every verb.
func (c ConfirmEnrolment) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c ConfirmEnrolment) LogValue() slog.Value { return slog.StringValue(c.String()) }

// Enrolled is a confirmed enrolment: the completed sign-in and the recovery codes, as shown
// (XXXXX-XXXXX), in this answer only. It formats and logs as the sign-in and the number of codes.
type Enrolled struct {
	SignedIn      SignedIn
	RecoveryCodes []string
}

// String describes the enrolment without its tokens or codes.
func (e Enrolled) String() string {
	return fmt.Sprintf("app.Enrolled{%s, RecoveryCodes: %d}", e.SignedIn, len(e.RecoveryCodes))
}

// GoString is String.
func (e Enrolled) GoString() string { return e.String() }

// Format writes String for every verb.
func (e Enrolled) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, e.String()) }

// LogValue implements slog.LogValuer with String.
func (e Enrolled) LogValue() slog.Value { return slog.StringValue(e.String()) }

// mfaChangeEnrolled is the notice_mfa_changed change of an enrolment (TDD-06 §7).
const mfaChangeEnrolled = "enrolled"

// Confirm confirms forced enrolment (TDD-03 §4.1 step 2). In order: L-12, counted first; the
// sign_in flow at enrolment under the handle, else CHALLENGE_CLOSED (I-20); L-11 on an unlocked
// read. The recovery codes are drawn, then one transaction locks the account and the flow (G-5),
// checks L-11 again, decides the sign-in again on the account's status and roles, verifies the
// code against the unconfirmed secret (none, because Start was not called or a factor was
// confirmed meanwhile, is CHALLENGE_CLOSED and not counted) and confirms the factor at the code's
// step (I-19), replaces
// the recovery codes with their MACs, writes the notice_mfa_changed notice and
// account.mfa_enrolled (via sign_in) to the outbox, audits mfa.enrol and completes the sign-in
// (SignIn.Complete, amr pwd, otp, mfa). A wrong code rolls all of that back and is counted as
// SignIn.SecondFactor counts it (L-10, L-11); no session exists before a confirmed factor (I-16).
// Every refusal under the locks rolls back, so it moves no version; a failure of the stores is
// not audited. The session is built from the flow as read under its lock.
func (e *Enrolment) Confirm(ctx context.Context, cmd ConfirmEnrolment) (Enrolled, error) {
	const op = "confirm enrolment"
	entry := AuditEntry{ActorKind: ActorAnonymous, Action: auditMFAEnrol, IP: cmd.IP, Details: map[string]any{"via": MFAEnrolledViaSignIn}}
	if err := e.d.Limits.CheckIP(ctx, RuleVerifyIP, cmd.IP); err != nil {
		return Enrolled{}, err // not audited: the per-IP limits bound the volume, not audit rows
	}
	f, err := e.find(ctx, cmd.Handle)
	if err != nil {
		return Enrolled{}, e.missed(ctx, entry, op, err)
	}
	entry.withFlow(f)
	entry.AccountID = f.AccountID
	if err := e.d.SignIn.o.Origins.Check(f.ClientID, cmd.Origin); err != nil {
		return Enrolled{}, e.fail(ctx, entry, op, err)
	}
	c, ok := e.d.SignIn.o.Clients[f.ClientID]
	if !ok {
		return Enrolled{}, fmt.Errorf("%s: client %q is not configured", op, f.ClientID)
	}
	a, err := e.d.Accounts.Get(ctx, f.AccountID)
	if hasCode(err, domain.CodeNotFound) {
		return Enrolled{}, e.fail(ctx, entry, op, challengeClosed())
	} else if err != nil {
		return Enrolled{}, fmt.Errorf("%s: %w", op, err)
	}
	if err := e.d.Factors.Limited(a); err != nil {
		return Enrolled{}, e.fail(ctx, entry, op, err)
	}
	shown, codes, err := e.recoveryCodes(a.ID)
	if err != nil {
		return Enrolled{}, fmt.Errorf("%s: %w", op, err)
	}
	batch := e.d.IDs.New()

	var (
		out    Enrolled
		answer error
	)
	err = e.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		la, lf, miss, err := e.lock(ctx, f)
		if err != nil {
			return err
		}
		if miss != nil {
			answer = miss
			return errRefused
		}
		st, _ := lf.State.(flow.SignInState) // lock checked it
		if answer = e.d.Factors.Limited(la); answer != nil {
			return errRefused
		}
		// The status or roles may have changed since the first factor: refuse before the code is
		// checked, so nothing is confirmed or counted.
		if answer, err = e.d.SignIn.decide(ctx, la, c); err != nil {
			return err
		} else if answer != nil {
			return errRefused
		}
		secret, err := e.unconfirmed(ctx, la.ID)
		if err != nil {
			return err
		}
		if secret == nil {
			// Start not called, or a factor confirmed meanwhile: there is nothing to verify the
			// code against, so it is not counted.
			answer = challengeClosed()
			return errRefused
		}
		step, matched := mfa.Match(secret, cmd.Code, e.d.Clock.Now(), e.d.Factors.o.SkewSteps)
		clear(secret)
		if !matched {
			return errWrongCode
		}
		// ConfirmTOTP is conditional on last_step (I-19); StartTOTP cleared it, so under the
		// locks a refusal here is a step already used, counted as a wrong code.
		if confirmed, err := e.d.Accounts.ConfirmTOTP(ctx, la.ID, step); err != nil {
			return err
		} else if !confirmed {
			return errWrongCode
		}
		if err := e.d.Accounts.ReplaceRecoveryCodes(ctx, la.ID, batch, codes); err != nil {
			return err
		}
		if _, err := e.d.Notices.Send(ctx, la, Notice{Purpose: message.NoticeMFAChanged, Variables: map[string]any{
			"change": mfaChangeEnrolled, "occurred_at": e.d.Clock.Now().Format(time.RFC3339),
		}}); err != nil {
			return err
		}
		if err := e.d.Outbox.Event(ctx, EventMFAEnrolled, la.ID, MFAEnrolled{AccountID: la.ID, Via: MFAEnrolledViaSignIn,
			Actor: AccountActor(la.ID)}); err != nil {
			return err
		}
		if err := e.success(ctx, entry, la.ID); err != nil {
			return err
		}
		out.SignedIn, err = e.d.SignIn.Complete(ctx, Completion{Account: la, ClientID: c.ID, Flow: &lf,
			First: st.FirstFactor, Second: flow.SecondTOTP, DeviceID: st.DeviceID, IP: cmd.IP})
		return err
	})
	if err == errWrongCode { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		failure, ferr := e.d.Factors.Fail(ctx, f.AccountID, &f)
		if ferr != nil {
			return Enrolled{}, fmt.Errorf("%s: %w", op, ferr)
		}
		return Enrolled{}, e.fail(ctx, entry, op, e.d.Factors.Answer(failure, true))
	}
	if err == errRefused { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		err = nil
	}
	if err := e.settle(ctx, entry, op, err, answer); err != nil {
		return Enrolled{}, err
	}
	out.RecoveryCodes = shown
	return out, nil
}

// recoveryCodes draws a batch of recovery codes for the account: as shown, and as stored, their
// MACs (TDD-03 §3.2). The drawn bytes are cleared once formatted and MACed; the shown strings are
// answered once and then left to the garbage collector, as Go strings cannot be cleared.
func (e *Enrolment) recoveryCodes(accountID uuid.UUID) ([]string, []account.RecoveryCode, error) {
	shown := make([]string, e.o.RecoveryCodes)
	codes := make([]account.RecoveryCode, e.o.RecoveryCodes)
	for i := range codes {
		c, err := mfa.NewRecoveryCode(e.d.Rand)
		if err != nil {
			return nil, nil, err
		}
		shown[i] = mfa.FormatRecoveryCode(c)
		codes[i] = account.RecoveryCode{ID: e.d.IDs.New(), MAC: e.d.MAC.RecoveryCode(accountID, c)}
		clear(c)
	}
	return shown, codes, nil
}

// unconfirmed returns the account's unconfirmed TOTP secret, for the caller to clear; nil when
// the account has no factor or a confirmed one.
func (e *Enrolment) unconfirmed(ctx context.Context, accountID uuid.UUID) ([]byte, error) {
	factor, err := e.d.Accounts.TOTPFactor(ctx, accountID)
	if hasCode(err, domain.CodeNotFound) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if factor.ConfirmedAt != nil {
		clear(factor.Secret)
		return nil, nil
	}
	return factor.Secret, nil
}

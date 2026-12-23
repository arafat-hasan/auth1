package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/mfa"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// MyTOTPDeps are the ports the account's own TOTP operations use. Every field is required.
type MyTOTPDeps struct {
	Reauth     *Reauthentication
	UnitOfWork UnitOfWork
	Accounts   Accounts
	Flows      Flows
	Factors    *SecondFactor
	Sessions   Sessions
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
func (d MyTOTPDeps) missing() []string {
	var out []string
	for _, f := range []struct {
		name string
		nil  bool
	}{
		{"Reauth", d.Reauth == nil}, {"UnitOfWork", d.UnitOfWork == nil}, {"Accounts", d.Accounts == nil},
		{"Flows", d.Flows == nil}, {"Sessions", d.Sessions == nil}, {"Outbox", d.Outbox == nil}, {"Factors", d.Factors == nil}, {"Notices", d.Notices == nil},
		{"MAC", d.MAC == nil}, {"Audit", d.Audit == nil}, {"Limits", d.Limits == nil}, {"IDs", d.IDs == nil},
		{"Clock", d.Clock == nil}, {"Rand", d.Rand == nil}, {"Logger", d.Logger == nil},
	} {
		if f.nil {
			out = append(out, f.name)
		}
	}
	return out
}

// MyTOTPOptions are the settings of the account's own TOTP operations from configuration.
type MyTOTPOptions struct {
	TOTP    EnrolmentOptions
	FlowTTL time.Duration // mfa.replacement_flow_ttl: how long a new authenticator may be confirmed
}

// MyTOTP is what a signed-in account does to its own TOTP factor: enable it (TDD-03 §4.2), replace
// the authenticator (§5.2), regenerate the recovery codes (§5.3) and remove it (§5.4). Enabling it
// when it is on, or replacing it or its codes when it is off, is MFA_STATE_INVALID. Enabling and
// removing emit an event; the others do not change the account's state. No secret, URI, handle or code goes into an error, an audit entry or
// a log (G-6).
type MyTOTP struct {
	d   MyTOTPDeps
	kit *totpKit
	ttl time.Duration
}

// NewMyTOTP returns the operations, or an error naming the missing dependencies or the bad option.
func NewMyTOTP(d MyTOTPDeps, o MyTOTPOptions) (*MyTOTP, error) {
	if m := d.missing(); len(m) > 0 {
		return nil, fmt.Errorf("my TOTP: missing %s", strings.Join(m, ", "))
	}
	if o.FlowTTL <= 0 {
		return nil, errors.New("my TOTP: the replacement's lifetime must be above 0")
	}
	kit, err := newTOTPKit(totpKit{accounts: d.Accounts, mac: d.MAC, ids: d.IDs, rand: d.Rand, notices: d.Notices,
		outbox: d.Outbox, clock: d.Clock, skew: d.Factors.o.SkewSteps}, o.TOTP)
	if err != nil {
		return nil, fmt.Errorf("my TOTP: %w", err)
	}
	return &MyTOTP{d: d, kit: kit, ttl: o.FlowTTL}, nil
}

// The audit actions of the account's own TOTP operations.
const (
	auditMFAEnrolStart    = "mfa.enrol_start"
	auditMFAReplaceStart  = "mfa.replace_start"
	auditMFAReplace       = "mfa.replace"
	auditMFARemove        = "mfa.remove"
	auditMFARecoveryCodes = "mfa.recovery_codes"
)

// The changes the notices of these operations name (TDD-06 §7).
const (
	mfaChangeReplaced        = "replaced"
	mfaChangeRemoved         = "removed"
	recoveryCodesRegenerated = "regenerated"
)

// needsTOTP refuses an account without a confirmed TOTP factor.
func needsTOTP(hasTOTP bool) error {
	if hasTOTP {
		return nil
	}
	return &domain.Error{Code: domain.CodeMFAStateInvalid, Detail: "The account has no authenticator set up."}
}

// needsNoTOTP refuses an account with a confirmed TOTP factor.
func needsNoTOTP(hasTOTP bool) error {
	if !hasTOTP {
		return nil
	}
	return &domain.Error{Code: domain.CodeMFAStateInvalid, Detail: "The account has an authenticator set up already."}
}

// Enable reauthenticates the caller and starts self-service enrolment (TDD-03 §4.2 step 1, POST
// /v1/me/totp): it stores a new secret as the account's unconfirmed factor, replacing an earlier
// unconfirmed one, and answers it. An account with TOTP on is refused before the password is
// verified: its reauthentication would need a second factor. Nothing changes at sign-in until
// ConfirmEnable.
func (m *MyTOTP) Enable(ctx context.Context, cur CurrentSession, p ReauthProof, meta RequestMeta) (TOTPSetup, error) {
	passed, err := m.d.Reauth.Password(ctx, ReauthRequest{Current: cur, Proof: p, Meta: meta,
		Action: auditMFAEnrolStart, Require: needsNoTOTP})
	if err != nil {
		return TOTPSetup{}, err
	}
	secret, err := mfa.NewSecret(m.d.Rand)
	if err != nil {
		return TOTPSetup{}, fmt.Errorf("%s: %w", auditMFAEnrolStart, err)
	}
	defer clear(secret)
	var label string
	err = m.d.Reauth.Do(ctx, passed, func(ctx context.Context, in Reauthenticated) (answer, err error) {
		if label, err = m.kit.label(ctx, in.Account); err != nil {
			return nil, err
		}
		if ok, err := m.d.Accounts.StartTOTP(ctx, in.Account.ID, secret); err != nil {
			return nil, err
		} else if !ok {
			return needsNoTOTP(true), nil
		}
		return nil, nil
	})
	if err != nil {
		return TOTPSetup{}, err
	}
	return m.kit.setup(label, secret), nil
}

// ConfirmTOTP confirms self-service enrolment with a first code (POST /v1/me/totp/confirm). It
// formats and logs without its code.
type ConfirmTOTP struct {
	Code flow.Secret
	Meta RequestMeta
}

// String describes the command without its code.
func (ConfirmTOTP) String() string { return "ConfirmTOTP{}" }

// GoString is String.
func (c ConfirmTOTP) GoString() string { return c.String() }

// Format writes String for every verb.
func (c ConfirmTOTP) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c ConfirmTOTP) LogValue() slog.Value { return slog.StringValue(c.String()) }

// ConfirmEnable turns TOTP on (TDD-03 §4.2 step 2) and returns the recovery codes as shown, in this
// answer only. In order: the Origin; L-12; the account's status; L-11. The recovery codes are
// drawn, then one transaction locks the account, checks the status, the session and L-11 again and
// confirms the unconfirmed factor (totpKit.confirm: the notice, account.mfa_enrolled via
// self_service), and audits. TOTP on already is MFA_STATE_INVALID; no unconfirmed secret, or one
// older than FlowTTL, is CHALLENGE_CLOSED; neither counts. A wrong code rolls back and counts in
// the account (L-11) alone: there is no flow. Any live session of the account may confirm; every
// session stays as it signed in.
func (m *MyTOTP) ConfirmEnable(ctx context.Context, cur CurrentSession, cmd ConfirmTOTP) (RecoveryCodes, error) {
	const op = auditMFAEnrol
	entry := AuditEntry{AccountID: cur.AccountID, ActorKind: ActorAccount, ActorID: cur.AccountID.String(),
		Action: op, Outcome: OutcomeSuccess, ClientID: cur.ClientID, IP: cmd.Meta.IP,
		Details: map[string]any{"via": MFAEnrolledViaSelfService}}
	if err := m.precheck(ctx, cur, cmd.Meta, entry, op); err != nil {
		return nil, err
	}
	shown, codes, err := m.kit.recoveryCodes(cur.AccountID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	err = m.confirmed(ctx, entry, op, nil, func(ctx context.Context) (skip NoticeSkip, answer, err error) {
		a, answer, err := m.d.Reauth.lockCaller(ctx, cur)
		if err != nil || answer != nil {
			return "", answer, err
		}
		if err := m.d.Factors.Limited(a); err != nil {
			return "", err, nil
		}
		f, err := m.d.Accounts.TOTPFactor(ctx, a.ID)
		if hasCode(err, domain.CodeNotFound) {
			return "", challengeClosed(), nil
		} else if err != nil {
			return "", nil, err
		}
		defer clear(f.Secret)
		if f.ConfirmedAt != nil {
			return "", needsNoTOTP(true), nil
		}
		if !m.d.Clock.Now().Before(f.CreatedAt.Add(m.ttl)) {
			return "", challengeClosed(), nil
		}
		skip, err = m.kit.confirm(ctx, a, f.Secret, cmd.Code, codes, MFAEnrolledViaSelfService)
		return skip, nil, err
	})
	if err != nil {
		return nil, err
	}
	return shown, nil
}

// precheck is what a confirmation checks before its transaction: L-12, not audited, the account's
// status and L-11, whose refusals are, as entry. The Origin comes first.
func (m *MyTOTP) precheck(ctx context.Context, cur CurrentSession, meta RequestMeta, entry AuditEntry, op string) error {
	fail := func(err error) error { return refuse(ctx, m.d.Audit, m.d.Logger, entry, op, err) }
	if err := m.d.Reauth.checkOrigin(cur, meta); err != nil {
		return fail(err)
	}
	if err := m.d.Limits.CheckIP(ctx, RuleVerifyIP, meta.IP); err != nil {
		return err // not audited: the per-IP limits bound the volume, not audit rows
	}
	return m.checkAccount(ctx, cur, entry, op)
}

// checkAccount refuses, on an unlocked read, an account without full access or at L-11.
func (m *MyTOTP) checkAccount(ctx context.Context, cur CurrentSession, entry AuditEntry, op string) error {
	a, err := m.d.Accounts.Get(ctx, cur.AccountID)
	if hasCode(err, domain.CodeNotFound) {
		return tokenInvalid() // purged since the middleware's check: no account to audit
	} else if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if err = fullAccess(a.Status); err == nil {
		err = m.d.Factors.Limited(a)
	}
	if err != nil {
		return refuse(ctx, m.d.Audit, m.d.Logger, entry, op, err)
	}
	return nil
}

// confirmed runs a confirmation, step, and its success audit in one transaction. A refusal, step's
// answer, rolls back and is audited; errWrongCode rolls back and counts in the account and, when
// there is one, the flow f.
func (m *MyTOTP) confirmed(ctx context.Context, entry AuditEntry, op string, f *flow.Flow, step func(ctx context.Context) (skip NoticeSkip, answer, err error)) error {
	var answer error
	err := m.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		var (
			skip NoticeSkip
			err  error
		)
		if skip, answer, err = step(ctx); err != nil {
			return err
		} else if answer != nil {
			return errRefused
		}
		if skip != "" {
			entry.Details["notice_skipped"] = string(skip)
		}
		return m.d.Audit.Write(ctx, entry)
	})
	switch {
	case err == nil:
		return nil
	case err == errWrongCode: //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		failure, ferr := m.d.Factors.Fail(ctx, entry.AccountID, f)
		if ferr != nil {
			return fmt.Errorf("%s: %w", op, ferr)
		}
		answer = m.d.Factors.Answer(failure, f != nil)
	case err != errRefused: //nolint:errorlint // as above
		return fmt.Errorf("%s: %w", op, err)
	}
	return refuse(ctx, m.d.Audit, m.d.Logger, entry, op, answer)
}

// TOTPReplacement is a started replacement: its flow, the handle (returned once, stored as its
// SHA-256), the new secret and when it expires. It formats and logs as its flow only.
type TOTPReplacement struct {
	FlowID    uuid.UUID
	Handle    flow.Secret
	Setup     TOTPSetup
	ExpiresAt time.Time
}

// String describes the replacement by its flow.
func (r TOTPReplacement) String() string { return fmt.Sprintf("TOTPReplacement{flow: %s}", r.FlowID) }

// GoString is String.
func (r TOTPReplacement) GoString() string { return r.String() }

// Format writes String for every verb.
func (r TOTPReplacement) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, r.String()) }

// LogValue implements slog.LogValuer with String.
func (r TOTPReplacement) LogValue() slog.Value { return slog.StringValue(r.String()) }

// StartReplacement reauthenticates the caller and opens a totp_replacement flow holding a new
// secret (TDD-03 §5.2 step 1, POST /v1/me/totp/replacement), cancelling an earlier one. The
// current factor stays in use until ConfirmReplacement commits.
func (m *MyTOTP) StartReplacement(ctx context.Context, cur CurrentSession, p ReauthProof, meta RequestMeta) (TOTPReplacement, error) {
	passed, err := m.d.Reauth.Password(ctx, ReauthRequest{Current: cur, Proof: p, Meta: meta,
		Action: auditMFAReplaceStart, Require: needsTOTP})
	if err != nil {
		return TOTPReplacement{}, err
	}
	secret, err := mfa.NewSecret(m.d.Rand)
	if err != nil {
		return TOTPReplacement{}, fmt.Errorf("%s: %w", auditMFAReplaceStart, err)
	}
	defer clear(secret)
	handle, err := flow.NewHandle(m.d.Rand)
	if err != nil {
		return TOTPReplacement{}, fmt.Errorf("%s: %w", auditMFAReplaceStart, err)
	}
	h := sha256.Sum256(handle)
	out := TOTPReplacement{FlowID: m.d.IDs.New(), Handle: handle, ExpiresAt: m.d.Clock.Now().Add(m.ttl)}
	err = m.d.Reauth.Do(ctx, passed, func(ctx context.Context, in Reauthenticated) (answer, err error) {
		label, err := m.kit.label(ctx, in.Account)
		if err != nil {
			return nil, err
		}
		if err := m.d.Flows.Open(ctx, flow.NewFlow{ID: out.FlowID, Kind: flow.KindTOTPReplacement, AccountID: in.Account.ID,
			ClientID: in.Current.ClientID, HandleHash: h[:], State: flow.TOTPReplacementState{}, PendingSecret: secret,
			ExpiresAt: out.ExpiresAt}); err != nil {
			return nil, err
		}
		out.Setup = m.kit.setup(label, secret)
		in.Details["flow_id"], in.Details["kind"] = out.FlowID.String(), string(flow.KindTOTPReplacement)
		return nil, nil
	})
	if err != nil {
		return TOTPReplacement{}, err
	}
	return out, nil
}

// ConfirmReplacement confirms a replacement with a first code of the new authenticator
// (POST /v1/me/totp/replacement/{flowId}/confirm). It formats and logs as its flow only.
type ConfirmReplacement struct {
	FlowID uuid.UUID
	Handle flow.Secret
	Code   flow.Secret
	Meta   RequestMeta
}

// String describes the command by its flow.
func (c ConfirmReplacement) String() string {
	return fmt.Sprintf("ConfirmReplacement{flow: %s}", c.FlowID)
}

// GoString is String.
func (c ConfirmReplacement) GoString() string { return c.String() }

// Format writes String for every verb.
func (c ConfirmReplacement) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c ConfirmReplacement) LogValue() slog.Value { return slog.StringValue(c.String()) }

// ConfirmReplacement replaces the authenticator (TDD-03 §5.2 step 2). In order: the Origin;
// L-12; the open totp_replacement flow under the id and handle, which must be the caller's
// account's, else CHALLENGE_CLOSED (I-20); the account's status; L-11. Then one transaction locks
// the account and the flow (G-5), checks the status, the session and L-11 again, verifies the
// code against the pending secret and makes that the factor's at the code's step, completes the
// flow, sends the notice and audits. The recovery codes stay. A code of a step at or
// before the last one the old factor was accepted in is a wrong one (I-19). A wrong code rolls
// back and counts in the flow (L-10) and the account (L-11); a factor removed since the start leaves nothing to replace:
// CHALLENGE_CLOSED, not counted. Any live session of the account may confirm: the handle proves
// the start, which reauthenticated.
func (m *MyTOTP) ConfirmReplacement(ctx context.Context, cur CurrentSession, cmd ConfirmReplacement) error {
	const op = auditMFAReplace
	entry := AuditEntry{AccountID: cur.AccountID, ActorKind: ActorAccount, ActorID: cur.AccountID.String(),
		Action: op, Outcome: OutcomeSuccess, ClientID: cur.ClientID, IP: cmd.Meta.IP, Details: map[string]any{}}
	fail := func(err error) error { return refuse(ctx, m.d.Audit, m.d.Logger, entry, op, err) }
	if err := m.d.Reauth.checkOrigin(cur, cmd.Meta); err != nil {
		return fail(err)
	}
	if err := m.d.Limits.CheckIP(ctx, RuleVerifyIP, cmd.Meta.IP); err != nil {
		return err // not audited: the per-IP limits bound the volume, not audit rows
	}
	h := sha256.Sum256(cmd.Handle)
	f, err := m.d.Flows.Find(ctx, cmd.FlowID, h[:])
	if err != nil {
		return fail(err)
	}
	if f.Kind != flow.KindTOTPReplacement || f.AccountID != cur.AccountID {
		return fail(challengeClosed())
	}
	entry.Details["flow_id"], entry.Details["kind"] = f.ID.String(), string(f.Kind)
	if err := m.checkAccount(ctx, cur, entry, op); err != nil {
		return err
	}
	return m.confirmed(ctx, entry, op, &f, func(ctx context.Context) (NoticeSkip, error, error) {
		return m.replace(ctx, cur, f, cmd.Code)
	})
}

// replace is ConfirmReplacement's transaction but for the audit. skip is why the notice was not
// sent, answer a refusal, and err errWrongCode for a code to count.
func (m *MyTOTP) replace(ctx context.Context, cur CurrentSession, f flow.Flow, code flow.Secret) (skip NoticeSkip, answer, err error) {
	a, answer, err := m.d.Reauth.lockCaller(ctx, cur)
	if err != nil || answer != nil {
		return "", answer, err
	}
	lf, err := m.d.Flows.LockFlow(ctx, f)
	if hasCode(err, domain.CodeChallengeClosed) {
		return "", err, nil
	} else if err != nil {
		return "", nil, err
	}
	defer clear(lf.PendingSecret)
	if err := m.d.Factors.Limited(a); err != nil {
		return "", err, nil
	}
	hasTOTP, err := confirmedTOTP(ctx, m.d.Accounts, a.ID)
	if err != nil {
		return "", nil, err
	}
	if !hasTOTP {
		return "", challengeClosed(), nil
	}
	now := m.d.Clock.Now()
	step, ok := mfa.Match(lf.PendingSecret, code, now, m.d.Factors.o.SkewSteps)
	if !ok {
		return "", nil, errWrongCode
	}
	// The factor is confirmed and locked, so a refusal is a step at or before its last one (I-19).
	if ok, err := m.d.Accounts.ReplaceTOTP(ctx, a.ID, lf.PendingSecret, step); err != nil {
		return "", nil, err
	} else if !ok {
		return "", nil, errWrongCode
	}
	if err := m.d.Flows.Complete(ctx, lf.ID); err != nil {
		return "", nil, err
	}
	skip, err = m.d.Notices.Send(ctx, a, Notice{Purpose: message.NoticeMFAChanged,
		Variables: map[string]any{"change": mfaChangeReplaced, "occurred_at": now.Format(time.RFC3339)}})
	return skip, nil, err
}

// RecoveryCodes are new recovery codes as shown to their owner, once. They format, log and marshal
// as their number.
type RecoveryCodes []string

// String describes the codes by their number.
func (c RecoveryCodes) String() string { return fmt.Sprintf("RecoveryCodes{%d}", len(c)) }

// GoString is String.
func (c RecoveryCodes) GoString() string { return c.String() }

// Format writes String for every verb.
func (c RecoveryCodes) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c RecoveryCodes) LogValue() slog.Value { return slog.StringValue(c.String()) }

// MarshalText implements encoding.TextMarshaler with String, so JSON never carries a code.
func (c RecoveryCodes) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// RegenerateRecoveryCodes reauthenticates the caller and replaces the recovery codes (TDD-03
// §5.3, POST /v1/me/recovery-codes), returning the new ones as shown, in this answer only:
// one transaction deletes the old batch, used and unused, stores the new one's MACs, sends the
// notice and audits.
func (m *MyTOTP) RegenerateRecoveryCodes(ctx context.Context, cur CurrentSession, p ReauthProof, meta RequestMeta) (RecoveryCodes, error) {
	passed, err := m.d.Reauth.Password(ctx, ReauthRequest{Current: cur, Proof: p, Meta: meta,
		Action: auditMFARecoveryCodes, Require: needsTOTP})
	if err != nil {
		return nil, err
	}
	shown, codes, err := m.kit.recoveryCodes(cur.AccountID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", auditMFARecoveryCodes, err)
	}
	batch := m.d.IDs.New()
	err = m.d.Reauth.Do(ctx, passed, func(ctx context.Context, in Reauthenticated) (answer, err error) {
		skip, err := m.replaceCodes(ctx, in.Account, batch, codes)
		if skip != "" {
			in.Details["notice_skipped"] = string(skip)
		}
		return nil, err
	})
	if err != nil {
		return nil, err
	}
	return shown, nil
}

// replaceCodes stores the batch in place of the account's recovery codes and sends the notice.
func (m *MyTOTP) replaceCodes(ctx context.Context, a account.Account, batch uuid.UUID, codes []account.RecoveryCode) (NoticeSkip, error) {
	if err := m.d.Accounts.ReplaceRecoveryCodes(ctx, a.ID, batch, codes); err != nil {
		return "", err
	}
	return m.d.Notices.Send(ctx, a, Notice{Purpose: message.NoticeRecoveryCodes,
		Variables: map[string]any{"change": recoveryCodesRegenerated, "remaining_codes": len(codes)}})
}

// errTOTPOff is what Remove's Require answers for an account without a confirmed TOTP factor. It is
// no domain error, so it is neither audited nor answered: Remove turns it into its success.
var errTOTPOff = errors.New("the account has no confirmed TOTP factor")

// Remove reauthenticates the caller and turns TOTP off (TDD-03 §5.4, DELETE /v1/me/totp): one
// transaction erases the factor and the recovery codes, cancels the open sign-ins and replacements,
// revokes every session but the caller's (mfa_removed), sends the notice, emits account.mfa_removed
// and audits. It is idempotent: with TOTP off, before the password is verified or by the time the
// account is locked, it succeeds and writes nothing. A secret only started is left as it is.
func (m *MyTOTP) Remove(ctx context.Context, cur CurrentSession, p ReauthProof, meta RequestMeta) error {
	passed, err := m.d.Reauth.Password(ctx, ReauthRequest{Current: cur, Proof: p, Meta: meta,
		Action: auditMFARemove, Require: func(hasTOTP bool) error {
			if !hasTOTP {
				return errTOTPOff
			}
			return nil
		}})
	if err == nil {
		err = m.d.Reauth.Do(ctx, passed, m.remove)
	}
	if errors.Is(err, errTOTPOff) {
		return nil
	}
	return err
}

// remove is Remove's operation, under Reauthentication.Do's account lock.
func (m *MyTOTP) remove(ctx context.Context, in Reauthenticated) (answer, err error) {
	id := in.Account.ID
	// Flows before sessions (G-5).
	if err := eraseMFA(ctx, m.d.Accounts, m.d.Flows, id, flow.CloseMFARemoved); err != nil {
		return nil, err
	}
	revoked, err := m.d.Sessions.RevokeAllExcept(ctx, id, in.Current.SessionID, session.RevokeMFARemoved)
	if err != nil {
		return nil, err
	}
	skip, err := m.d.Notices.Send(ctx, in.Account, Notice{Purpose: message.NoticeMFAChanged,
		Variables: map[string]any{"change": mfaChangeRemoved, "occurred_at": m.d.Clock.Now().Format(time.RFC3339)}})
	if err != nil {
		return nil, err
	}
	if err := m.d.Outbox.Event(ctx, EventMFARemoved, id, MFARemoved{AccountID: id, Actor: AccountActor(id)}); err != nil {
		return nil, err
	}
	in.Details["sessions_revoked"] = revoked
	if skip != "" {
		in.Details["notice_skipped"] = string(skip)
	}
	return nil, nil
}

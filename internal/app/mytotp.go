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
	FlowTTL time.Duration // mfa.replacement_flow_ttl: how long a replacement may be confirmed
}

// MyTOTP is what an account with a confirmed TOTP factor does to it itself: replace the
// authenticator (TDD-03 §5.2) and regenerate the recovery codes (§5.3). Without one, both are
// MFA_STATE_INVALID. Neither emits an event: the account's state does not change. No secret, URI,
// handle or code goes into an error, an audit entry or a log (G-6).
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
	auditMFAReplaceStart  = "mfa.replace_start"
	auditMFAReplace       = "mfa.replace"
	auditMFARecoveryCodes = "mfa.recovery_codes"
)

// The changes the notices of these operations name (TDD-06 §7).
const (
	mfaChangeReplaced        = "replaced"
	recoveryCodesRegenerated = "regenerated"
)

// needsTOTP refuses an account without a confirmed TOTP factor.
func needsTOTP(hasTOTP bool) error {
	if hasTOTP {
		return nil
	}
	return &domain.Error{Code: domain.CodeMFAStateInvalid, Detail: "The account has no authenticator set up."}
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
	a, err := m.d.Accounts.Get(ctx, cur.AccountID)
	if hasCode(err, domain.CodeNotFound) {
		return tokenInvalid() // purged since the middleware's check: no account to audit
	} else if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if err := fullAccess(a.Status); err != nil {
		return fail(err)
	}
	if err := m.d.Factors.Limited(a); err != nil {
		return fail(err)
	}

	var answer error
	err = m.d.UnitOfWork.Do(ctx, func(ctx context.Context) error {
		var (
			skip NoticeSkip
			err  error
		)
		skip, answer, err = m.replace(ctx, cur, f, cmd.Code)
		if err != nil {
			return err
		} else if answer != nil {
			return errRefused
		}
		if skip != "" {
			entry.Details["notice_skipped"] = string(skip)
		}
		return m.d.Audit.Write(ctx, entry)
	})
	if err == errWrongCode { //nolint:errorlint // exactly the sentinel: a rollback failure joined to it is a failure
		failure, ferr := m.d.Factors.Fail(ctx, f.AccountID, &f)
		if ferr != nil {
			return fmt.Errorf("%s: %w", op, ferr)
		}
		return fail(m.d.Factors.Answer(failure, true))
	}
	if err == errRefused { //nolint:errorlint // as above
		return fail(answer)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	return nil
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

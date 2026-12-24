package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/password"
	"github.com/arafat-hasan/auth1/internal/domain/session"
)

// PasswordChangeDeps are the ports the password change uses. Every field is required.
type PasswordChangeDeps struct {
	Reauth   *Reauthentication
	Accounts Accounts
	Flows    Flows
	Sessions Sessions
	Notices  *Notices
	Outbox   OutboxWriter
	Hasher   PasswordHasher
	Registry *identifier.Registry
	Clock    Clock
}

// missing returns the names of the fields of d that are nil.
func (d PasswordChangeDeps) missing() []string {
	var out []string
	for _, f := range []struct {
		name string
		nil  bool
	}{
		{"Reauth", d.Reauth == nil}, {"Accounts", d.Accounts == nil}, {"Flows", d.Flows == nil}, {"Sessions", d.Sessions == nil},
		{"Notices", d.Notices == nil}, {"Outbox", d.Outbox == nil},
		{"Hasher", d.Hasher == nil}, {"Registry", d.Registry == nil}, {"Clock", d.Clock == nil},
	} {
		if f.nil {
			out = append(out, f.name)
		}
	}
	return out
}

// PasswordChange is the account holder's change of password (TDD-03 §1.5).
type PasswordChange struct {
	d      PasswordChangeDeps
	policy password.Policy
}

// NewPasswordChange returns the password change under policy, or an error naming the missing
// dependencies.
func NewPasswordChange(d PasswordChangeDeps, policy password.Policy) (*PasswordChange, error) {
	if m := d.missing(); len(m) > 0 {
		return nil, fmt.Errorf("password change: missing %s", strings.Join(m, ", "))
	}
	return &PasswordChange{d: d, policy: policy}, nil
}

// auditPasswordChange is the audit action of a password change.
const auditPasswordChange = "password.change"

// ChangePassword is POST /v1/me/password. It formats and logs without either password or the
// second factor.
type ChangePassword struct {
	Proof       ReauthProof
	NewPassword flow.Secret
	Meta        RequestMeta
}

// String describes the command by its proof.
func (c ChangePassword) String() string { return fmt.Sprintf("ChangePassword{%s}", c.Proof) }

// GoString is String.
func (c ChangePassword) GoString() string { return c.String() }

// Format writes String for every verb.
func (c ChangePassword) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// LogValue implements slog.LogValuer with String.
func (c ChangePassword) LogValue() slog.Value { return slog.StringValue(c.String()) }

// Change reauthenticates the caller and replaces the password: one transaction stores the new
// hash, cancels the sign-ins still waiting for a code or a second step (cancelPasswordFlows),
// revokes every session but the caller's (password_changed), sends the notice, emits
// account.password_changed and audits. A new password the policy refuses is PASSWORD_REJECTED
// only once the second factor has passed: answered earlier it would tell that the current
// password was right. For the same reason a failed reauthentication costs the hash a success
// would have run.
func (c *PasswordChange) Change(ctx context.Context, cur CurrentSession, cmd ChangePassword) error {
	passed, err := c.d.Reauth.Password(ctx, ReauthRequest{Current: cur, Proof: cmd.Proof, Meta: cmd.Meta,
		Action: auditPasswordChange, Shadow: func(ctx context.Context) error {
			rejected, err := c.check(ctx, cur, cmd.NewPassword)
			if err != nil || rejected != nil {
				return err
			}
			_, err = c.d.Hasher.VerifyDummy(ctx, cmd.NewPassword)
			return err
		}})
	if err != nil {
		return err
	}
	rejected, err := c.check(ctx, cur, cmd.NewPassword)
	if err != nil {
		return fmt.Errorf("%s: %w", auditPasswordChange, err)
	}
	var phc, kid string
	if rejected == nil {
		if phc, kid, err = c.d.Hasher.Hash(ctx, cmd.NewPassword); err != nil {
			return fmt.Errorf("%s: %w", auditPasswordChange, err)
		}
	}
	return c.d.Reauth.Do(ctx, passed, func(ctx context.Context, in Reauthenticated) (answer, err error) {
		if rejected != nil {
			return rejected, nil
		}
		id := in.Account.ID
		if err := c.d.Accounts.SetPassword(ctx, id, phc, kid); err != nil {
			return nil, err
		}
		// Flows before sessions (G-5).
		if err := cancelPasswordFlows(ctx, c.d.Flows, id); err != nil {
			return nil, err
		}
		revoked, err := c.d.Sessions.RevokeAllExcept(ctx, id, in.Current.SessionID, session.RevokePasswordChanged)
		if err != nil {
			return nil, err
		}
		skip, err := c.d.Notices.Send(ctx, in.Account, Notice{Purpose: message.NoticePasswordChanged,
			Variables: map[string]any{"occurred_at": c.d.Clock.Now().Format(time.RFC3339), "how": "changed"}})
		if err != nil {
			return nil, err
		}
		if err := c.d.Outbox.Event(ctx, EventPasswordChanged, id, PasswordChanged{AccountID: id, Actor: AccountActor(id)}); err != nil {
			return nil, err
		}
		in.Details["sessions_revoked"] = revoked
		if skip != "" {
			in.Details["notice_skipped"] = string(skip)
		}
		return nil, nil
	})
}

// check applies the policy to the new password with the account's identifiers (TDD-03 §2) and
// returns PASSWORD_REJECTED, or nil.
func (c *PasswordChange) check(ctx context.Context, cur CurrentSession, pw flow.Secret) (rejected, err error) {
	ids, err := c.d.Accounts.Identifiers(ctx, cur.AccountID)
	if err != nil {
		return nil, err
	}
	var variants []string
	for _, id := range ids {
		variants = append(variants, c.d.Registry.Variants(id.Type, id.Value)...)
	}
	return password.Rejected(password.Check(pw, variants, c.policy)), nil
}

// cancelPasswordFlows cancels the open flows of the locked account that its old password may have
// begun: the sign-ins, as one that passed it must not end in a session (one by code, which did not,
// ends with them), and an email or phone change, which must not apply after a new password took the
// account back (TDD-03 §1.5, TDD-02 §6).
func cancelPasswordFlows(ctx context.Context, flows Flows, accountID uuid.UUID) error {
	for _, kind := range []flow.Kind{flow.KindSignIn, flow.KindEmailChange, flow.KindPhoneChange} {
		if _, err := flows.CancelOpen(ctx, accountID, kind, flow.ClosePasswordChanged); err != nil {
			return err
		}
	}
	return nil
}

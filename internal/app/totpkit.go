package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain/account"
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

// EnrolmentOptions are the settings of a new TOTP factor from configuration, for enrolment and for
// the account's own replacement and recovery codes.
type EnrolmentOptions struct {
	// Issuer is mfa.totp.issuer: not empty.
	Issuer string
	// Label is mfa.totp.label.
	Label TOTPLabel
	// RecoveryCodes is mfa.recovery_codes: how many codes a batch holds; at least 1.
	RecoveryCodes int
}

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

// MarshalText implements encoding.TextMarshaler with String, so JSON never carries the secret.
func (s TOTPSetup) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// totpKit makes what a new TOTP factor hands to its owner: the otpauth:// URI with its label, and
// a batch of recovery codes. Forced enrolment and the account's own TOTP operations share it.
type totpKit struct {
	accounts Accounts
	mac      MAC
	ids      IDGenerator
	rand     io.Reader
	o        EnrolmentOptions
}

// newTOTPKit returns the kit, or an error naming the bad option.
func newTOTPKit(accounts Accounts, mac MAC, ids IDGenerator, rand io.Reader, o EnrolmentOptions) (*totpKit, error) {
	if o.Issuer == "" {
		return nil, errors.New("the TOTP issuer is empty")
	}
	switch o.Label {
	case TOTPLabelEmail, TOTPLabelDisplayName, TOTPLabelNone:
	default:
		return nil, fmt.Errorf("the TOTP label %q is not email, display_name or none", o.Label)
	}
	if o.RecoveryCodes < 1 {
		return nil, errors.New("a batch needs at least one recovery code")
	}
	return &totpKit{accounts: accounts, mac: mac, ids: ids, rand: rand, o: o}, nil
}

// setup is secret as its owner enrols it, under label.
func (k *totpKit) setup(label string, secret []byte) TOTPSetup {
	return TOTPSetup{Secret: mfa.EncodeSecret(secret), URI: mfa.URI(k.o.Issuer, label, secret)}
}

// label is the URI's label for the account: its verified email, its display name, or none;
// none too for the email label when the account has no verified email.
func (k *totpKit) label(ctx context.Context, a account.Account) (string, error) {
	switch k.o.Label {
	case TOTPLabelDisplayName:
		return a.DisplayName, nil
	case TOTPLabelEmail:
		ids, err := k.accounts.Identifiers(ctx, a.ID)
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

// recoveryCodes draws a batch of recovery codes for the account: as shown, and as stored, their
// MACs (TDD-03 §3.2). The drawn bytes are cleared once formatted and MACed; the shown strings are
// answered once and then left to the garbage collector, as Go strings cannot be cleared.
func (k *totpKit) recoveryCodes(accountID uuid.UUID) ([]string, []account.RecoveryCode, error) {
	shown := make([]string, k.o.RecoveryCodes)
	codes := make([]account.RecoveryCode, k.o.RecoveryCodes)
	for i := range codes {
		c, err := mfa.NewRecoveryCode(k.rand)
		if err != nil {
			return nil, nil, err
		}
		shown[i] = mfa.FormatRecoveryCode(c)
		codes[i] = account.RecoveryCode{ID: k.ids.New(), MAC: k.mac.RecoveryCode(accountID, c)}
		clear(c)
	}
	return shown, codes, nil
}

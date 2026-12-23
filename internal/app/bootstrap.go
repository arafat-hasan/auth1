package app

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"

	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
)

// BootstrapJob is the bootstrap job's name: its metric label, the id of its system actor and the
// prefix of its idempotency keys.
const BootstrapJob = "bootstrap"

// bootstrapCaller is the caller of auth1's own idempotent requests (TDD-05 §4).
const bootstrapCaller = "system"

// ErrInvitationExpired reports a bootstrap invitation past its expiry whose account the flow-expiry
// job has not released yet. The run fails on it, and a later one invites anew.
var ErrInvitationExpired = errors.New("the invitation expired and is not released yet")

// ErrInvitationKeyHeld reports a bootstrap email that has no open invitation and cannot get one yet:
// its idempotency key still holds an earlier one, since closed or expired, or made with other
// settings. The run fails on it, and one after retention.idempotency_keys invites anew.
var ErrInvitationKeyHeld = errors.New("not invited: its idempotency key is still held by an earlier invitation")

// BootstrapStore answers what bootstrap decides on (TDD-02 §8.1). Neither method locks: the
// idempotency key settles two leaders that overlap.
type BootstrapStore interface {
	// RoleHeld reports whether an account past pending and not deleted holds one of roles.
	RoleHeld(ctx context.Context, roles []string) (bool, error)
	// Invited reports whether a pending account that holds one of roles has value, normalised, as a
	// current identifier of type idType and an invitation still open. ErrInvitationExpired says that
	// it has only an expired one.
	Invited(ctx context.Context, idType, value string, roles []string) (bool, error)
}

// BootstrapDeps are the components of Bootstrap. Every field is required.
type BootstrapDeps struct {
	Invitations *Invitations
	Store       BootstrapStore
	Index       BlindIndex
	// RequestHash is the request hash of TDD-05 §4, as the Idempotency-Key middleware computes it.
	RequestHash func(method, escapedPath string, body []byte) ([]byte, error)
	Logger      *slog.Logger
}

// BootstrapEmail is an address of bootstrap.emails_file. It formats and logs as its line alone.
type BootstrapEmail struct {
	Value string // normalised
	Line  int    // its line in the file, from 1
}

// String names the address by its line.
func (e BootstrapEmail) String() string { return fmt.Sprintf("line %d", e.Line) }

// GoString is String.
func (e BootstrapEmail) GoString() string { return e.String() }

// Format writes String for every verb.
func (e BootstrapEmail) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, e.String()) }

// LogValue implements slog.LogValuer with String.
func (e BootstrapEmail) LogValue() slog.Value { return slog.StringValue(e.String()) }

// MarshalText implements encoding.TextMarshaler with String, so JSON never carries the address.
func (e BootstrapEmail) MarshalText() ([]byte, error) { return []byte(e.String()), nil }

// BootstrapOptions are the bootstrap settings, checked at start-up. Every field is required.
type BootstrapOptions struct {
	// Emails are the addresses, each once (ParseBootstrapEmails).
	Emails []BootstrapEmail
	// Roles is bootstrap.roles, and ClientID a client that has links and allows all of them.
	Roles    []string
	ClientID string
}

// Bootstrap invites a new deployment's first administrators (SDD D-11, TDD-02 §8.1).
type Bootstrap struct {
	d BootstrapDeps
	o BootstrapOptions
}

// NewBootstrap returns the job, or an error naming a missing dependency or option, an address that is
// not normalised, or a client or role with which no invitation could go.
func NewBootstrap(d BootstrapDeps, o BootstrapOptions) (*Bootstrap, error) {
	var missing []string
	for _, f := range []struct {
		name string
		ok   bool
	}{
		{"Invitations", d.Invitations != nil}, {"Store", d.Store != nil}, {"Index", d.Index != nil},
		{"RequestHash", d.RequestHash != nil}, {"Logger", d.Logger != nil},
		{"Emails", len(o.Emails) > 0}, {"Roles", len(o.Roles) > 0}, {"ClientID", o.ClientID != ""},
	} {
		if !f.ok {
			missing = append(missing, f.name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("bootstrap: missing %s", strings.Join(missing, ", "))
	}
	c, ok := d.Invitations.o.Clients[o.ClientID]
	if !ok || !c.Links {
		return nil, fmt.Errorf("bootstrap: client %q is not one with links", o.ClientID)
	}
	if bad := without(o.Roles, d.Invitations.o.Roles); len(bad) > 0 {
		return nil, fmt.Errorf("bootstrap: roles %v are not in the catalogue", bad)
	}
	if bad := without(o.Roles, c.AllowedRoles); len(bad) > 0 {
		return nil, fmt.Errorf("bootstrap: client %q does not allow the roles %v", o.ClientID, bad)
	}
	for _, e := range o.Emails {
		if v, err := d.Invitations.r.d.Registry.Normalise(emailType, e.Value); err != nil || v != e.Value {
			return nil, fmt.Errorf("bootstrap: the address on %v is not normalised", e)
		}
	}
	o.Emails, o.Roles = slices.Clone(o.Emails), slices.Clone(o.Roles)
	return &Bootstrap{d: d, o: o}, nil
}

// ParseBootstrapEmails reads bootstrap.emails_file: one address per line, blank lines and lines
// starting with # ignored. It returns the addresses in file order, each once, at its first line. An
// error names the line, never what it holds.
func ParseBootstrapEmails(r io.Reader, reg *identifier.Registry) ([]BootstrapEmail, error) {
	var out []BootstrapEmail
	sc, line := bufio.NewScanner(r), 0
	for sc.Scan() {
		line++
		s := sc.Text()
		if line == 1 {
			s = strings.TrimPrefix(s, "\ufeff") // some editors save UTF-8 with a byte-order mark
		}
		s = strings.TrimSpace(s)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if _, ok := reg.Type(emailType); !ok {
			return nil, fmt.Errorf("line %d: an address, but identifiers has no %s", line, emailType)
		}
		email, err := reg.Normalise(emailType, s)
		if err != nil {
			return nil, fmt.Errorf("line %d: not a valid email address", line)
		}
		if !slices.ContainsFunc(out, func(e BootstrapEmail) bool { return e.Value == email }) {
			out = append(out, BootstrapEmail{Value: email, Line: line})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("line %d: %w", line+1, err)
	}
	return out, nil
}

// Run invites every email not invited yet, unless an account past pending already holds a bootstrap
// role: then someone can invite others, and bootstrap is finished. A pending account does not
// finish it, or a crash after the first email would leave the others uninvited. Each email is
// invited in a transaction of its own. One that another account holds verified (IDENTIFIER_TAKEN) is
// logged and skipped; any other refusal or failure lets the rest go on and fails the run, so the
// scheduler tries it again. So does an email whose key is held although it has no open invitation
// (ErrInvitationKeyHeld): a run that succeeds ends the job. The log names an email by its line in
// the file alone.
func (b *Bootstrap) Run(ctx context.Context) error {
	held, err := b.d.Store.RoleHeld(ctx, b.o.Roles)
	if err != nil {
		return fmt.Errorf("bootstrap: %w", err)
	}
	if held {
		b.d.Logger.InfoContext(ctx, "bootstrap: finished, an account holds a bootstrap role")
		return nil
	}
	var failed []error
	for _, email := range b.o.Emails {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failed, err)...)
		}
		err := b.invite(ctx, email)
		switch {
		case err == nil:
		case hasCode(err, domain.CodeIdentifierTaken):
			b.d.Logger.WarnContext(ctx, "bootstrap: email skipped", "line", email.Line, "code", string(domain.CodeIdentifierTaken))
		default:
			failed = append(failed, fmt.Errorf("bootstrap: the email on %v: %w", email, err))
		}
	}
	return errors.Join(failed...)
}

// invite invites email unless a pending account with a bootstrap role has it. The key makes a
// concurrent leader's invitation a replay of this one, which must then be found: a replay, or a
// reused key, with no open invitation is ErrInvitationKeyHeld.
func (b *Bootstrap) invite(ctx context.Context, email BootstrapEmail) error {
	invited, err := b.d.Store.Invited(ctx, emailType, email.Value, b.o.Roles)
	if err != nil || invited {
		return err
	}
	name, _, _ := strings.Cut(email.Value, "@")
	cmd := CreateInvitation{Email: email.Value, DisplayName: name, ClientID: b.o.ClientID, Roles: b.o.Roles,
		Locale: b.d.Invitations.o.DefaultLocale}
	req, err := b.request(cmd)
	if err != nil {
		return err
	}
	ran := false
	if _, err := b.d.Invitations.d.Idempotency.Run(ctx, req, func(ctx context.Context) error {
		ran = true
		_, err := b.d.Invitations.create(ctx, inviter{kind: ActorSystem, id: BootstrapJob}, cmd)
		return err
	}, func(err error) (IdempotentResponse, error) {
		if err != nil {
			return IdempotentResponse{Status: 503}, nil //nolint:nilerr // Run returns err, storing nothing: a later run tries again
		}
		return IdempotentResponse{Status: 201}, nil
	}); err != nil && !hasCode(err, domain.CodeIdempotencyKeyReused) {
		return err
	}
	if ran {
		b.d.Logger.InfoContext(ctx, "bootstrap: email invited", "line", email.Line)
		return nil
	}
	switch invited, err := b.d.Store.Invited(ctx, emailType, email.Value, b.o.Roles); {
	case err != nil:
		return err
	case !invited:
		return ErrInvitationKeyHeld
	}
	b.d.Logger.InfoContext(ctx, "bootstrap: email already invited by another leader", "line", email.Line)
	return nil
}

// request is the idempotency request of cmd: the key bootstrap:<email bidx>, and the hash of the
// POST /v1/invitations it stands for.
func (b *Bootstrap) request(cmd CreateInvitation) (IdempotencyRequest, error) {
	bidx, err := b.d.Index.Compute(emailType, []byte(cmd.Email))
	if err != nil {
		return IdempotencyRequest{}, err
	}
	body, err := json.Marshal(map[string]any{"email": cmd.Email, "display_name": cmd.DisplayName,
		"client_id": cmd.ClientID, "roles": cmd.Roles, "locale": cmd.Locale})
	if err != nil {
		return IdempotencyRequest{}, err
	}
	hash, err := b.d.RequestHash("POST", "/v1/invitations", body)
	if err != nil {
		return IdempotencyRequest{}, err
	}
	return IdempotencyRequest{Caller: bootstrapCaller, Key: BootstrapJob + ":" + hex.EncodeToString(bidx), Hash: hash}, nil
}

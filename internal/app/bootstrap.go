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

// BootstrapOptions are the bootstrap settings, checked at start-up. Every field is required.
type BootstrapOptions struct {
	// Emails are the normalised addresses, each once (ParseBootstrapEmails).
	Emails []string
	// Roles is bootstrap.roles, and ClientID a client that has links and allows all of them.
	Roles    []string
	ClientID string
}

// Bootstrap invites a new deployment's first administrators (SDD D-11, TDD-02 §8.1).
type Bootstrap struct {
	d BootstrapDeps
	o BootstrapOptions
}

// NewBootstrap returns the job, or an error naming a missing dependency or option.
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
	o.Emails, o.Roles = slices.Clone(o.Emails), slices.Clone(o.Roles)
	return &Bootstrap{d: d, o: o}, nil
}

// ParseBootstrapEmails reads bootstrap.emails_file: one address per line, blank lines and lines
// starting with # ignored. It returns the normalised addresses in file order, each once. An error
// names the line, never what it holds.
func ParseBootstrapEmails(r io.Reader, reg *identifier.Registry) ([]string, error) {
	var out []string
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
		if !slices.Contains(out, email) {
			out = append(out, email)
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
// invited in a transaction of its own. One that can never be (IDENTIFIER_TAKEN, a key used for
// another request) is logged and skipped; any other refusal or failure lets the rest go on and
// fails the run, so the scheduler tries it again. The log names an email by its position alone.
func (b *Bootstrap) Run(ctx context.Context) error {
	held, err := b.d.Store.RoleHeld(ctx, b.o.Roles)
	if err != nil {
		return fmt.Errorf("bootstrap: %w", err)
	}
	if held {
		return nil
	}
	var failed []error
	for n, email := range b.o.Emails {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failed, err)...)
		}
		err := b.invite(ctx, n+1, email)
		switch code := codeOf(err); {
		case err == nil:
		case code == domain.CodeIdentifierTaken, code == domain.CodeIdempotencyKeyReused:
			b.d.Logger.WarnContext(ctx, "bootstrap: email skipped", "position", n+1, "code", string(code))
		default:
			failed = append(failed, fmt.Errorf("bootstrap: email %d: %w", n+1, err))
		}
	}
	return errors.Join(failed...)
}

// invite invites the nth email unless a pending account with a bootstrap role has it. The key
// makes a concurrent leader's invitation a replay of this one.
func (b *Bootstrap) invite(ctx context.Context, n int, email string) error {
	invited, err := b.d.Store.Invited(ctx, emailType, email, b.o.Roles)
	if err != nil || invited {
		return err
	}
	name, _, _ := strings.Cut(email, "@")
	cmd := CreateInvitation{Email: email, DisplayName: name, ClientID: b.o.ClientID, Roles: b.o.Roles,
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
	}); err != nil {
		return err
	}
	if ran {
		b.d.Logger.InfoContext(ctx, "bootstrap: email invited", "position", n)
	} else {
		b.d.Logger.InfoContext(ctx, "bootstrap: email already invited under its idempotency key", "position", n)
	}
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

// codeOf returns the code of the domain error in err, empty when it holds none.
func codeOf(err error) domain.Code {
	var de *domain.Error
	if errors.As(err, &de) {
		return de.Code
	}
	return ""
}

package app

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/domain/account"
)

// AccessGrant is what an access token is issued from (TDD-04 §1): the session, the account at
// this moment and the client.
type AccessGrant struct {
	SessionID uuid.UUID
	ClientID  string
	AMR       []string
	AuthTime  time.Time
	AccountID uuid.UUID
	Status    account.Status
	Roles     []string // all the account's roles, before the client's allowed roles
	Audience  string   // the client's
	Allowed   []string // the client's allowed_roles
}

// AccessToken is an issued access token. It formats and logs without its token.
type AccessToken struct {
	Token      string // the compact JWS; a bearer credential, never logged
	ExpiresAt  time.Time
	Restricted bool // issued to a restricted session, with the self audience
}

// String describes t without its token.
func (t AccessToken) String() string {
	return fmt.Sprintf("app.AccessToken{ExpiresAt: %s, Restricted: %t}", t.ExpiresAt.Format(time.RFC3339), t.Restricted)
}

// GoString is String.
func (t AccessToken) GoString() string { return t.String() }

// Format writes String for every verb.
func (t AccessToken) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, t.String()) }

// LogValue implements slog.LogValuer with String.
func (t AccessToken) LogValue() slog.Value { return slog.StringValue(t.String()) }

// AccessIssuer issues access tokens (TDD-04 §1): tokens.Issuer. A full token for an active
// account, a restricted one for a suspended or banned account; any other status is an error.
type AccessIssuer interface {
	Issue(g AccessGrant) (AccessToken, error)
}

// AccessClaims are the claims of a verified access token that introspection answers (TDD-04 §6
// step 5). The token's status claim is not among them: introspection answers the status now.
type AccessClaims struct {
	Subject   uuid.UUID // sub, the account id
	SessionID uuid.UUID // sid
	ID        uuid.UUID // jti
	Audience  string
	ClientID  string
	Roles     []string // as signed; empty, never nil, for a restricted token
	AMR       []string
	ExpiresAt time.Time
	IssuedAt  time.Time
}

// ErrAccessTokenInvalid matches every refusal of AccessTokens.ValidateAccess: a token that fails
// TDD-04 §6 steps 1–2. Its error text never holds any part of the token.
var ErrAccessTokenInvalid = errors.New("app: access token invalid")

// ErrSigningKeyUnusable is the failure of ValidateAccess when the published key a token names
// cannot verify: a keyring fault, not a bad token, so it does not match ErrAccessTokenInvalid.
var ErrSigningKeyUnusable = errors.New("app: published signing key cannot verify")

// AccessTokens verifies user access tokens (TDD-04 §6 steps 1–2): tokens.Validator. Form, typ,
// key and its alg, signature, iss, times with leeway, and aud a client's or the self audience.
type AccessTokens interface {
	ValidateAccess(token string) (AccessClaims, error)
}

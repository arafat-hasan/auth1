package tokens_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/lestrrat-go/jwx/v3/jwa"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/app/tokens"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

var _ app.AccessTokens = (*tokens.Validator)(nil)

func TestValidateAccessClaims(t *testing.T) {
	t.Parallel()
	e := newEnv(config())
	at, err := e.iss.IssueAccess(session(), acct(account.StatusActive), client())
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.val.ValidateAccess(at.Token)
	if err != nil {
		t.Fatal(err)
	}
	issued := time.Unix(now.Unix(), 0).UTC()
	want := app.AccessClaims{
		Subject: accountID, SessionID: sessionID, ID: at.ID,
		Audience: appAudience, ClientID: "web",
		Roles: []string{"a", "b"}, AMR: []string{"pwd", "otp", "mfa"},
		ExpiresAt: issued.Add(15 * time.Minute), IssuedAt: issued,
	}
	if d := cmp.Diff(want, got); d != "" {
		t.Errorf("ValidateAccess (-want +got):\n%s", d)
	}
}

func TestValidateAccessRestricted(t *testing.T) {
	t.Parallel()
	e := newEnv(config())
	at, err := e.iss.IssueAccess(session(), acct(account.StatusBanned), client())
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.val.ValidateAccess(at.Token)
	if err != nil {
		t.Fatal(err)
	}
	if got.Audience != selfAudience || got.Roles == nil || len(got.Roles) != 0 {
		t.Errorf("restricted claims: aud %q, roles %#v; want the self audience and roles []", got.Audience, got.Roles)
	}
}

// TestValidateAccessRefusals: every refusal of Validate, a token for an audience that is neither
// a client's nor the self audience (T-24), and a service token match ErrAccessTokenInvalid and
// carry no claims.
func TestValidateAccessRefusals(t *testing.T) {
	t.Parallel()
	rows := refusals()
	rows = append(rows,
		refusal{name: "foreign audience", token: func(t *testing.T, e *env) string {
			rsaKid, _ := e.keys.Kids()
			return sign(t, jwa.RS256(), e.keys.Private(rsaKid), map[string]any{"kid": rsaKid, "typ": "at+jwt"},
				with(validClaims(t, e), map[string]any{"aud": "https://elsewhere.example.com"}))
		}},
		refusal{name: "service token", token: func(t *testing.T, e *env) string {
			st, err := e.iss.IssueService("billing", []string{"directory:read"})
			if err != nil {
				t.Fatal(err)
			}
			return st.Token
		}},
		refusal{name: "empty", token: func(*testing.T, *env) string { return "" }},
		refusal{name: "over 8 KiB", token: func(t *testing.T, e *env) string { return ofLength(t, e, 8<<10+1) }},
	)
	for _, tt := range rows {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(config())
			tok := tt.token(t, e)
			if tt.clock != nil {
				tt.clock(e)
			}
			got, err := e.val.ValidateAccess(tok)
			if !errors.Is(err, app.ErrAccessTokenInvalid) || errors.Is(err, app.ErrSigningKeyUnusable) {
				t.Fatalf("err = %v; want ErrAccessTokenInvalid only", err)
			}
			if d := cmp.Diff(app.AccessClaims{}, got); d != "" {
				t.Errorf("claims alongside a refusal (-want +got):\n%s", d)
			}
		})
	}
}

func TestValidateAccessKeyUnusable(t *testing.T) {
	t.Parallel()
	e := newEnv(config())
	rsaKid, ecKid := e.keys.Kids()
	tok := validToken(t, e)
	v, err := tokens.NewValidator(config(), stubKeys{app.PublicKey{Kid: rsaKid, Alg: "RS256", Key: e.keys.Private(ecKid).Public()}}, e.clock)
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.ValidateAccess(tok)
	if !errors.Is(err, app.ErrSigningKeyUnusable) || errors.Is(err, app.ErrAccessTokenInvalid) {
		t.Errorf("err = %v; want ErrSigningKeyUnusable, not ErrAccessTokenInvalid", err)
	}
}

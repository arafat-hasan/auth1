package app_test

// GET /v1/me and GET /v1/me/sessions on PostgreSQL (TDD-04 §2): the account refreshEnv signs
// in, its profile and its live sessions.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
)

// meAllowedRoles are the clients' allowed_roles in the Me tests.
var meAllowedRoles = map[string][]string{"web": {"member", "auditor"}, "native": {"member"}, "secure": {"member"}, "admin": {"admin"}}

type meEnv struct {
	*refreshEnv
	me *app.Me
}

func newMeEnv(t *testing.T) *meEnv {
	t.Helper()
	e := &meEnv{refreshEnv: newRefreshEnv(t)}
	registry, err := identifier.NewRegistry(identifier.Builtin(), map[string]identifier.Policy{
		"email": {Required: true, Verify: flow.MethodEmailCode, SignIn: true},
		"phone": {Verify: flow.MethodSMSOTP, CallingCodes: []string{"44"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.me, err = app.NewMe(app.MeDeps{UnitOfWork: e.uow, Accounts: e.repo, Sessions: e.sessions,
		Outbox: postgres.NewOutbox(e.db, system.UUIDv7{}), Audit: e.audit, Registry: registry,
		Logger: slog.New(slog.NewTextHandler(e.logs, nil))},
		app.MeOptions{AllowedRoles: meAllowedRoles, Locales: []string{"en", "en-GB", "fr"}, Origins: testOrigins})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// current signs the refresh account in on client and returns its session as a bearer request
// names it.
func (e *meEnv) current(t *testing.T, client string) app.CurrentSession {
	t.Helper()
	tok := e.login(t, client)
	return app.CurrentSession{AccountID: e.user.ID, SessionID: tok.SessionID, ClientID: client}
}

// grant gives the account roles beside member, under its lock.
func (e *meEnv) grant(t *testing.T, id uuid.UUID, roles ...string) {
	t.Helper()
	e.do(t, func(ctx context.Context) error {
		if _, err := e.repo.GetForUpdate(ctx, id); err != nil {
			return err
		}
		return e.repo.SetRoles(ctx, id, append([]string{"member"}, roles...), "system")
	})
}

// codeOf is err's domain code, or "" for none.
func codeOf(err error) domain.Code {
	var de *domain.Error
	if errors.As(err, &de) {
		return de.Code
	}
	return ""
}

// printed is v as fmt and slog show it.
func printed(v any) string {
	var buf bytes.Buffer
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "v", v)
	return fmt.Sprintf("%v %+v %#v %s", v, v, v, buf.String())
}

func TestMeGet(t *testing.T) {
	t.Parallel()
	e := newMeEnv(t)
	cur := e.current(t, "web")
	e.grant(t, e.user.ID, "auditor", "admin")
	e.do(t, func(ctx context.Context) error {
		if _, err := e.repo.GetForUpdate(ctx, e.user.ID); err != nil {
			return err
		}
		return e.repo.AddIdentifier(ctx, e.user.ID, account.NewIdentifier{ID: system.UUIDv7{}.New(), Type: "phone", Value: "+447700900100"})
	})

	got, err := e.me.Get(t.Context(), cur)
	if err != nil {
		t.Fatal(err)
	}
	want := app.Profile{
		AccountID: e.user.ID, DisplayName: "Ada", Status: account.StatusActive, Locale: "en-GB",
		Roles: []string{"auditor", "member"}, // the account's roles ∩ web's allowed_roles, sorted
		Identifiers: []app.MaskedIdentifier{
			{Type: "email", Masked: "r•••@example.org", Verified: true},
			{Type: "phone", Masked: "••••••••0100"},
		},
	}
	if diff := cmp.Diff(want, got, cmpopts.IgnoreFields(app.MaskedIdentifier{}, "VerifiedAt")); diff != "" {
		t.Errorf("Get (-want +got):\n%s", diff)
	}
	if len(got.Identifiers) == 2 && (got.Identifiers[0].VerifiedAt == nil || got.Identifiers[1].VerifiedAt != nil) {
		t.Errorf("verified_at: email %v, phone %v; want the email's only", got.Identifiers[0].VerifiedAt, got.Identifiers[1].VerifiedAt)
	}
	if s := printed(got); strings.Contains(s, "Ada") || strings.Contains(s, "example.org") || strings.Contains(s, "0100") {
		t.Errorf("the profile prints %q", s)
	}
}

// TestMeGetRestricted: a suspended account has no roles in its profile, and its status_until.
func TestMeGetRestricted(t *testing.T) {
	t.Parallel()
	e := newMeEnv(t)
	cur := e.current(t, "web")
	until := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Microsecond)
	e.exec(t, "UPDATE accounts SET status = 'suspended', status_reason = 'abuse', status_until = ? WHERE id = ?", until, e.user.ID)
	got, err := e.me.Get(t.Context(), cur)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != account.StatusSuspended || got.StatusUntil == nil || !got.StatusUntil.Equal(until) || len(got.Roles) != 0 || got.Roles == nil {
		t.Errorf("status %s until %v, roles %#v; want suspended until %v, roles []", got.Status, got.StatusUntil, got.Roles, until)
	}
}

// TestMeGetFactors: mfa_enrolled is a confirmed TOTP factor, and recovery_codes_remaining the
// unused codes.
func TestMeGetFactors(t *testing.T) {
	t.Parallel()
	e := newMeEnv(t)
	cur := app.CurrentSession{AccountID: e.accountID, SessionID: uuid.New(), ClientID: "web"}
	got, err := e.me.Get(t.Context(), cur)
	if err != nil {
		t.Fatal(err)
	}
	if !got.MFAEnrolled || got.RecoveryCodesRemaining != len(mfaCodes) {
		t.Errorf("enrolled %v, %d codes; want true, %d", got.MFAEnrolled, got.RecoveryCodesRemaining, len(mfaCodes))
	}
	e.exec(t, "UPDATE totp_factors SET confirmed_at = NULL WHERE account_id = ?", e.accountID)
	e.exec(t, "UPDATE recovery_codes SET used_at = now() WHERE id IN (SELECT id FROM recovery_codes WHERE account_id = ? LIMIT 2)", e.accountID)
	if got, err = e.me.Get(t.Context(), cur); err != nil {
		t.Fatal(err)
	}
	if got.MFAEnrolled || got.RecoveryCodesRemaining != len(mfaCodes)-2 {
		t.Errorf("unconfirmed factor: enrolled %v, %d codes; want false, %d", got.MFAEnrolled, got.RecoveryCodesRemaining, len(mfaCodes)-2)
	}
}

// TestMeGetGoneAccount: an account that holds no tokens (deleted, pending) is TOKEN_INVALID.
func TestMeGetGoneAccount(t *testing.T) {
	t.Parallel()
	e := newMeEnv(t)
	cur := e.current(t, "web")
	e.exec(t, "UPDATE accounts SET status = 'deleted' WHERE id = ?", e.user.ID)
	if _, err := e.me.Get(t.Context(), cur); codeOf(err) != domain.CodeTokenInvalid {
		t.Errorf("Get = %v, want TOKEN_INVALID", err)
	}
}

func TestMeSessions(t *testing.T) {
	t.Parallel()
	e := newMeEnv(t)
	first := e.current(t, "web")
	second := e.current(t, "native")
	revoked := e.current(t, "web")
	e.exec(t, "UPDATE sessions SET revoked_at = now(), revoke_reason = 'operator' WHERE id = ?", revoked.SessionID)

	got, err := e.me.Sessions(t.Context(), first)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%d sessions, want 2: %v", len(got), got)
	}
	// Newest first; only the caller's is current.
	if got[0].ID != second.SessionID || got[0].ClientID != "native" || got[0].Current {
		t.Errorf("first: %+v, want native's, not current", got[0])
	}
	if got[1].ID != first.SessionID || got[1].ClientID != "web" || !got[1].Current {
		t.Errorf("second: %+v, want web's, current", got[1])
	}
	for _, s := range got {
		if s.CreatedAt.IsZero() || s.LastUsedAt.IsZero() {
			t.Errorf("%v: times %v, %v", s.ID, s.CreatedAt, s.LastUsedAt)
		}
	}
}

// TestMeGetUnknownType: an identifier whose type is no longer configured shows a fixed mask, never
// its value, and is logged by type only.
func TestMeGetUnknownType(t *testing.T) {
	t.Parallel()
	e := newMeEnv(t)
	cur := e.current(t, "web")
	e.exec(t, "UPDATE identifiers SET type = 'legacy' WHERE account_id = ?", e.user.ID)
	got, err := e.me.Get(t.Context(), cur)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Identifiers) != 1 || got.Identifiers[0].Type != "legacy" || got.Identifiers[0].Masked != "•••" {
		t.Fatalf("identifiers %+v, want legacy masked •••", got.Identifiers)
	}
	logs := e.logs.String()
	if !strings.Contains(logs, "legacy") || strings.Contains(logs, "example.org") {
		t.Errorf("logs: want the type only:\n%s", logs)
	}
}

// TestCurrentSessionPrints: the current session prints and logs without its ids.
func TestCurrentSessionPrints(t *testing.T) {
	t.Parallel()
	cur := app.CurrentSession{AccountID: uuid.New(), SessionID: uuid.New(), ClientID: "web"}
	if s := printed(cur); strings.Contains(s, cur.AccountID.String()) || strings.Contains(s, cur.SessionID.String()) || strings.Contains(s, "web") {
		t.Errorf("printed %q", s)
	}
}

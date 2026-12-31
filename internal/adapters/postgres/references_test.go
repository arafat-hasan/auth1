package postgres_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// referencesEnv is a pending account with an open registration flow, beside the resolver's store.
type referencesEnv struct {
	*flowsEnv
	refs       *postgres.DeliveryReferences
	logs       *bytes.Buffer
	account    uuid.UUID
	identifier uuid.UUID
	value      string
	flow       flow.NewFlow
}

func referencesDB(t *testing.T) *referencesEnv {
	t.Helper()
	e := flowsDB(t)
	acc := e.flowAccount(t)
	id, value := e.identifierOf(t, acc)
	f := e.newFlow(acc, flow.KindRegistration, handle("references"))
	e.open(t, f)
	logs := &bytes.Buffer{}
	return &referencesEnv{
		flowsEnv: e, refs: postgres.NewDeliveryReferences(e.app, e.fc, slog.New(slog.NewTextHandler(logs, nil))),
		logs: logs, account: acc, identifier: id, value: value, flow: f,
	}
}

// otp opens a code challenge to the account's identifier and returns it.
func (e *referencesEnv) otp(t *testing.T, code string) flow.NewChallengeRecord {
	t.Helper()
	c := e.otpChallenge(e.flow.ID, e.identifier, e.value, code)
	e.openChallenges(t, e.flow, c)
	return c
}

// link opens a link challenge to a value under change and returns it.
func (e *referencesEnv) link(t *testing.T, value, token string) flow.NewChallengeRecord {
	t.Helper()
	c := e.linkChallenge(e.flow.ID, value, token)
	e.openChallenges(t, e.flow, c)
	return c
}

// TestReferencesOpenChallenge checks rule 2 on an open challenge: the secret with its purpose and
// client, and the target value.
func TestReferencesOpenChallenge(t *testing.T) {
	t.Parallel()
	e := referencesDB(t)
	ctx := t.Context()
	c := e.otp(t, "123456")
	got, ok, err := e.refs.ChallengeSecret(ctx, c.ID)
	if err != nil || !ok {
		t.Fatalf("secret: %v %v", ok, err)
	}
	if want := (app.OpenSecret{Value: "123456", Purpose: flow.PurposeVerifyIdentifier, ClientID: "web"}); got != want {
		t.Errorf("secret = %+v; want %+v", got, want)
	}
	l := e.link(t, "new@example.org", "link-token")
	if got, ok, err := e.refs.ChallengeSecret(ctx, l.ID); err != nil || !ok || got.Value != "link-token" ||
		got.Purpose != flow.PurposeEmailChangeNew {
		t.Errorf("link secret = %+v %v %v", got, ok, err)
	}
	if v, ok, err := e.refs.ChallengeTarget(ctx, l.ID); err != nil || !ok || v != "new@example.org" {
		t.Errorf("target = %q %v %v", v, ok, err)
	}
	// A challenge to an identifier has no target value: only an address under change has one.
	if v, ok, err := e.refs.ChallengeTarget(ctx, c.ID); err != nil || ok {
		t.Errorf("target of a challenge to an identifier = %q %v %v; want not found", v, ok, err)
	}
}

// TestReferencesClosedChallenge checks rule 2's boundaries: a closed, expired or exhausted
// challenge resolves nothing, though its target value is still stored.
func TestReferencesClosedChallenge(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		close string
	}{
		{"closed", `UPDATE challenges SET closed_at = now(), secret = NULL WHERE id = ?`},
		{"consumed", `UPDATE challenges SET closed_at = now(), consumed_at = now(), secret = NULL WHERE id = ?`},
		{"expired", `UPDATE challenges SET expires_at = now() - interval '1 second' WHERE id = ?`},
		{"exhausted", `UPDATE challenges SET attempts = max_attempts WHERE id = ?`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := referencesDB(t)
			ctx := t.Context()
			l := e.link(t, "new@example.org", "link-token")
			e.exec(t, tc.close, l.ID)
			if v, ok, err := e.refs.ChallengeSecret(ctx, l.ID); err != nil || ok {
				t.Errorf("secret = %+v %v %v; want not found", v, ok, err)
			}
			if v, ok, err := e.refs.ChallengeTarget(ctx, l.ID); err != nil || ok {
				t.Errorf("target = %q %v %v; want not found", v, ok, err)
			}
		})
	}
}

// TestReferencesIdentifier checks rule 3: a current identifier, and a retired one only inside the
// window it is given.
func TestReferencesIdentifier(t *testing.T) {
	t.Parallel()
	e := referencesDB(t)
	ctx := t.Context()
	week := 7 * 24 * time.Hour
	if v, ok, err := e.refs.Identifier(ctx, e.identifier, 0); err != nil || !ok || v != e.value {
		t.Fatalf("current = %q %v %v", v, ok, err)
	}
	e.exec(t, `UPDATE identifiers SET retired_at = now() - interval '1 hour' WHERE id = ?`, e.identifier)
	if v, ok, err := e.refs.Identifier(ctx, e.identifier, week); err != nil || !ok || v != e.value {
		t.Errorf("retired 1 h ago, 7-day window = %q %v %v; want found", v, ok, err)
	}
	if v, ok, err := e.refs.Identifier(ctx, e.identifier, 0); err != nil || ok {
		t.Errorf("retired 1 h ago, no window = %q %v %v; want not found", v, ok, err)
	}
	if v, ok, err := e.refs.Identifier(ctx, e.identifier, 30*time.Minute); err != nil || ok {
		t.Errorf("retired 1 h ago, 30-minute window = %q %v %v; want not found", v, ok, err)
	}
	e.exec(t, `UPDATE identifiers SET retired_at = now() - interval '8 days' WHERE id = ?`, e.identifier)
	if v, ok, err := e.refs.Identifier(ctx, e.identifier, week); err != nil || ok {
		t.Errorf("retired 8 days ago = %q %v %v; want not found", v, ok, err)
	}
}

// TestReferencesDisplayName checks rule 4: any account but a deleted one.
func TestReferencesDisplayName(t *testing.T) {
	t.Parallel()
	e := referencesDB(t)
	ctx := t.Context()
	for _, status := range []string{"pending", "active"} {
		e.exec(t, `UPDATE accounts SET status = ? WHERE id = ?`, status, e.account)
		if v, ok, err := e.refs.DisplayName(ctx, e.account); err != nil || !ok || v != "Ada Lovelace" {
			t.Errorf("%s = %q %v %v", status, v, ok, err)
		}
	}
	e.exec(t, `UPDATE accounts SET status = 'deleted' WHERE id = ?`, e.account)
	if v, ok, err := e.refs.DisplayName(ctx, e.account); err != nil || ok {
		t.Errorf("deleted = %q %v %v; want not found", v, ok, err)
	}
}

// TestReferencesUnknown checks that ids and request ids that name nothing are not found.
func TestReferencesUnknown(t *testing.T) {
	t.Parallel()
	e := referencesDB(t)
	ctx := t.Context()
	id := e.ids.New()
	if _, ok, err := e.refs.ChallengeSecret(ctx, id); err != nil || ok {
		t.Errorf("secret: %v %v", ok, err)
	}
	if _, ok, err := e.refs.ChallengeTarget(ctx, id); err != nil || ok {
		t.Errorf("target: %v %v", ok, err)
	}
	if _, ok, err := e.refs.Identifier(ctx, id, time.Hour); err != nil || ok {
		t.Errorf("identifier: %v %v", ok, err)
	}
	if _, ok, err := e.refs.DisplayName(ctx, id); err != nil || ok {
		t.Errorf("display name: %v %v", ok, err)
	}
	if _, ok, err := e.refs.Request(ctx, id.String()+":1"); err != nil || ok {
		t.Errorf("request: %v %v", ok, err)
	}
}

// TestReferencesRequest checks rule 1's lookup: the delivery row by request id, its body decoded,
// a notice's request id being its row id; an event row with the same key is not a request.
func TestReferencesRequest(t *testing.T) {
	t.Parallel()
	e := referencesDB(t)
	ctx := t.Context()
	outbox := postgres.NewOutbox(e.app, e.ids)
	c := e.otp(t, "123456")
	deadline := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	req := app.DeliveryRequest{
		RequestID: c.ID.String() + ":1", Type: "auth.email_verification_code", Channel: "email", Locale: "en",
		Recipient: app.IdentifierRef(e.identifier), Variables: map[string]any{"code": app.SecretRef(c.ID)},
		Deadline: &deadline,
	}
	notice := app.DeliveryRequest{
		Type: "auth.notice_sessions_revoked", Channel: "email", Locale: "en", Recipient: app.IdentifierRef(e.identifier),
		Variables: map[string]any{"reason": "user", "occurred_at": "2026-12-03T10:00:00Z"},
	}
	e.do(t, func(ctx context.Context) error {
		if _, err := e.repo.GetForUpdate(ctx, e.account); err != nil {
			return err
		}
		if err := outbox.Delivery(ctx, e.account, req); err != nil {
			return err
		}
		if err := outbox.Delivery(ctx, e.account, notice); err != nil {
			return err
		}
		return outbox.Event(ctx, "account.test", e.account, map[string]string{"request_id": "event-only"})
	})

	row, ok, err := e.refs.Request(ctx, req.RequestID)
	if err != nil || !ok {
		t.Fatalf("request: %v %v", ok, err)
	}
	if row.AccountID != e.account || row.ID == uuid.Nil || row.Request.Type != req.Type ||
		row.Request.Recipient != req.Recipient || row.Request.Variables["code"] != app.SecretRef(c.ID) {
		t.Errorf("row = %+v", row)
	}
	var noticeID uuid.UUID
	if err := e.su.QueryRowContext(ctx, `SELECT id FROM outbox WHERE type = ?`, notice.Type).Scan(&noticeID); err != nil {
		t.Fatal(err)
	}
	got, ok, err := e.refs.Request(ctx, noticeID.String())
	if err != nil || !ok || got.ID != noticeID || got.Request.RequestID != noticeID.String() ||
		got.Request.Variables["reason"] != "user" {
		t.Errorf("notice = %+v %v %v", got, ok, err)
	}
	e.exec(t, `UPDATE outbox SET body = jsonb_set(body, '{request_id}', '"event-row"') WHERE destination = 'event'`)
	if _, ok, err := e.refs.Request(ctx, "event-row"); err != nil || ok {
		t.Errorf("an event row's request_id: %v %v; want not found", ok, err)
	}
	if _, ok, err := e.refs.Request(ctx, "a\x00b"); err != nil || ok {
		t.Errorf("a request id with a NUL: %v %v; want not found", ok, err)
	}

	// A delivery row whose body is not a delivery request (here, without its recipient) is not
	// found, and logged by its row id, never its body.
	e.exec(t, `UPDATE outbox SET body = body - 'recipient' WHERE id = '`+noticeID.String()+`'`)
	if got, ok, err := e.refs.Request(ctx, noticeID.String()); err != nil || ok || got.ID != uuid.Nil {
		t.Errorf("a bad body: %+v %v %v; want not found", got, ok, err)
	}
	logs := e.logs.String()
	if !strings.Contains(logs, "level=ERROR") || !strings.Contains(logs, noticeID.String()) ||
		strings.Contains(logs, "occurred_at") || strings.Contains(logs, "sessions_revoked") {
		t.Errorf("logs %q; want the row id logged, without the body", logs)
	}
}

package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

var _ app.IntrospectionStore = (*postgres.Sessions)(nil)

// introspect reads the session with IntrospectSession, outside any transaction.
func (e *sessionsEnv) introspect(ctx context.Context, t *testing.T, id uuid.UUID) (app.IntrospectedSession, bool) {
	t.Helper()
	s, found, err := e.sessions.IntrospectSession(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	return s, found
}

func TestIntrospectSessionLive(t *testing.T) {
	t.Parallel()
	e := sessionsDB(t)
	s := e.start(t, "a")
	e.exec(t, "UPDATE accounts SET status = 'active' WHERE id = ?", s.AccountID)

	got, found := e.introspect(t.Context(), t, s.ID)
	if !found {
		t.Fatal("session not found")
	}
	want := app.IntrospectedSession{AccountID: s.AccountID, ClientID: s.ClientID, Live: true, Status: account.StatusActive,
		DeviceID: *s.DeviceID}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("IntrospectSession (-want +got):\n%s", diff)
	}
}

// TestIntrospectSessionNoDevice: a native client's session has no device, which reads as zero.
func TestIntrospectSessionNoDevice(t *testing.T) {
	t.Parallel()
	e := sessionsDB(t)
	s := e.start(t, "a")
	e.exec(t, "UPDATE sessions SET device_id = NULL WHERE id = ?", s.ID)
	if got, found := e.introspect(t.Context(), t, s.ID); !found || got.DeviceID != uuid.Nil {
		t.Errorf("found %t, device %s; want none", found, got.DeviceID)
	}
}

func TestIntrospectSessionNotLive(t *testing.T) {
	t.Parallel()
	e := sessionsDB(t)
	sets := map[string]string{
		"revoked":  "revoked_at = now(), revoke_reason = 'operator'",
		"idle":     "idle_expires_at = now() - interval '1 second'",
		"absolute": "absolute_expires_at = now() - interval '1 second'",
	}
	for name, set := range sets {
		s := e.start(t, name)
		e.exec(t, "UPDATE sessions SET "+set+" WHERE id = ?", s.ID)
		got, found := e.introspect(t.Context(), t, s.ID)
		if !found || got.Live {
			t.Errorf("%s session: found %t, live %t; want found, not live", name, found, got.Live)
		}
	}
}

// TestIntrospectSessionStatus: the account's status is read as stored, whatever it is.
func TestIntrospectSessionStatus(t *testing.T) {
	t.Parallel()
	e := sessionsDB(t)
	for _, st := range []struct {
		status account.Status
		reason any
	}{{account.StatusSuspended, "review"}, {account.StatusBanned, "abuse"}, {account.StatusDeleted, nil}} {
		s := e.start(t, string(st.status))
		e.exec(t, "UPDATE accounts SET status = ?, status_reason = ? WHERE id = ?", string(st.status), st.reason, s.AccountID)
		if got, found := e.introspect(t.Context(), t, s.ID); !found || got.Status != st.status || !got.Live {
			t.Errorf("found %t, %+v; want a live session, status %s", found, got, st.status)
		}
	}
}

func TestIntrospectSessionUnknown(t *testing.T) {
	t.Parallel()
	e := sessionsDB(t)
	if got, found := e.introspect(t.Context(), t, e.ids.New()); found || got != (app.IntrospectedSession{}) {
		t.Errorf("unknown session: found %t, %+v", found, got)
	}
}

// TestIntrospectSessionLocksNothing checks the read waits for no lock: another transaction holds
// the account and the session FOR UPDATE, and the read still answers at once.
func TestIntrospectSessionLocksNothing(t *testing.T) {
	t.Parallel()
	e := sessionsDB(t)
	s := e.start(t, "a")
	tx, err := e.app.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(t.Context(), "SELECT 1 FROM accounts WHERE id = ? FOR UPDATE", s.AccountID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(t.Context(), "SELECT 1 FROM sessions WHERE id = ? FOR UPDATE", s.ID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, found := e.introspect(ctx, t, s.ID); !found {
		t.Error("session not found while locked")
	}
}

func TestIntrospectSessionStoreDown(t *testing.T) {
	t.Parallel()
	e := sessionsDB(t)
	s := e.start(t, "a")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := e.sessions.IntrospectSession(ctx, s.ID); err == nil {
		t.Error("IntrospectSession on an ended context: no error")
	}
}

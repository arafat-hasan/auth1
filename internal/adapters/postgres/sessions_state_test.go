package postgres_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

// TestSessionState: State reads a session's account, client and liveness, and the account's
// status, by the database's now(), for a bearer request (TDD-04 §1).
func TestSessionState(t *testing.T) {
	t.Parallel()
	e := sessionsDB(t)
	live := e.start(t, "live")
	e.exec(t, "UPDATE accounts SET status = 'active' WHERE id = ?", live.AccountID)
	revoked := e.another(t, live.AccountID, "revoked")
	e.exec(t, "UPDATE sessions SET revoked_at = now(), revoke_reason = 'signed_out' WHERE id = ?", revoked.ID)
	idle := e.another(t, live.AccountID, "idle")
	e.exec(t, "UPDATE sessions SET idle_expires_at = now() - interval '1 second' WHERE id = ?", idle.ID)
	absolute := e.another(t, live.AccountID, "absolute")
	e.exec(t, "UPDATE sessions SET absolute_expires_at = now() - interval '1 second' WHERE id = ?", absolute.ID)
	gone := e.start(t, "gone")
	e.exec(t, "UPDATE accounts SET status = 'deleted' WHERE id = ?", gone.AccountID)

	tests := []struct {
		name string
		id   uuid.UUID
		want app.SessionState
		ok   bool
	}{
		{"live", live.ID, app.SessionState{AccountID: live.AccountID, ClientID: live.ClientID, Live: true, AccountStatus: account.StatusActive}, true},
		{"revoked", revoked.ID, app.SessionState{AccountID: live.AccountID, ClientID: live.ClientID, AccountStatus: account.StatusActive}, true},
		{"idle expired", idle.ID, app.SessionState{AccountID: live.AccountID, ClientID: live.ClientID, AccountStatus: account.StatusActive}, true},
		{"absolute expired", absolute.ID, app.SessionState{AccountID: live.AccountID, ClientID: live.ClientID, AccountStatus: account.StatusActive}, true},
		{"account deleted", gone.ID, app.SessionState{AccountID: gone.AccountID, ClientID: gone.ClientID, Live: true, AccountStatus: account.StatusDeleted}, true},
		{"unknown", uuid.New(), app.SessionState{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok, err := e.sessions.State(context.Background(), tt.id)
			if err != nil {
				t.Fatalf("State: %v", err)
			}
			if ok != tt.ok {
				t.Fatalf("ok = %v, want %v", ok, tt.ok)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("State (-want +got):\n%s", diff)
			}
		})
	}
}

// TestSessionStateTakesNoLock: State answers while another transaction holds the session's lock.
func TestSessionStateTakesNoLock(t *testing.T) {
	t.Parallel()
	e := sessionsDB(t)
	s := e.start(t, "a")
	e.do(t, func(ctx context.Context) error {
		if _, _, err := e.sessions.FindToken(ctx, tokenHash("a"), grace); err != nil {
			return err
		}
		// Not derived from ctx, which carries the transaction: State must answer from another connection.
		other, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if _, ok, err := e.sessions.State(other, s.ID); err != nil || !ok { //nolint:contextcheck // outside the transaction on purpose
			t.Errorf("State under another transaction's lock: %v, %v", ok, err)
		}
		return nil
	})
}

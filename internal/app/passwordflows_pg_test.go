package app_test

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// openChanges opens an email change and a phone change of id, as someone who knew its password
// would have, and returns their ids.
func (e *mfaEnv) openChanges(t *testing.T, id uuid.UUID) []uuid.UUID {
	t.Helper()
	var ids []uuid.UUID
	for kind, state := range map[flow.Kind]flow.State{
		flow.KindEmailChange: flow.EmailChangeState{ConfirmOld: flow.ConfirmOldNotify},
		flow.KindPhoneChange: flow.PhoneChangeState{},
	} {
		f := flow.NewFlow{ID: system.UUIDv7{}.New(), Kind: kind, AccountID: id, ClientID: "web", State: state,
			ExpiresAt: e.clock.Now().Add(time.Hour)}
		h := sha256.Sum256(f.ID[:])
		f.HandleHash = h[:]
		if err := e.uow.Do(t.Context(), func(ctx context.Context) error {
			if _, err := e.accounts.GetForUpdate(ctx, id); err != nil {
				return err
			}
			return e.flows.Open(ctx, f)
		}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, f.ID)
	}
	return ids
}

// wantPasswordChanged checks that each flow is cancelled because the password changed.
func (e *mfaEnv) wantPasswordChanged(t *testing.T, ids []uuid.UUID) {
	t.Helper()
	for _, id := range ids {
		if _, cancelled, reason, _ := e.flowState(t, id); !cancelled || reason != "password_changed" {
			t.Errorf("flow cancelled %t (%s), want password_changed", cancelled, reason)
		}
	}
}

// TestPasswordChangeCancelsChanges: an email or phone change that the old password started cannot
// apply after the password changed; another account's stays open.
func TestPasswordChangeCancelsChanges(t *testing.T) {
	t.Parallel()
	e := newChangeEnv(t)
	mine, theirs := e.openChanges(t, e.plainID), e.openChanges(t, e.accountID)
	cur, _ := e.browser(t, e.plainID)
	if err := e.to(t, cur, proof(mfaPassword), newPassword); err != nil {
		t.Fatal(err)
	}
	e.wantPasswordChanged(t, mine)
	for _, id := range theirs {
		if _, cancelled, _, _ := e.flowState(t, id); cancelled {
			t.Error("another account's change was cancelled")
		}
	}
}

// TestPasswordChangeStopsTakeover: whoever knew the old password holds the link and the code of
// changes they started; after the owner's new password neither applies.
func TestPasswordChangeStopsTakeover(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t, withNotify)
	s := e.mustStartEmail(t, newEmail)
	f := e.startPhone(t, e.plainID)
	token, code := e.secret(t, s.FlowID, flow.PurposeEmailChangeNew), e.phoneCode(t, f)
	pc, err := app.NewPasswordChange(app.PasswordChangeDeps{Reauth: e.reauth, Accounts: e.accounts, Flows: e.flows, Sessions: e.sessions,
		Notices: e.deps.Notices, Outbox: e.ideps.Outbox, Hasher: e.hasher, Registry: e.ideps.Registry, Clock: e.clock}, changePolicy)
	if err != nil {
		t.Fatal(err)
	}
	// From the session that started the phone change, the one a password change leaves live.
	if err := pc.Change(t.Context(), f.cur, app.ChangePassword{Proof: proof(mfaPassword), NewPassword: flow.Secret(newPassword), Meta: changeMeta}); err != nil {
		t.Fatal(err)
	}
	_, err = e.link(t, token)
	wantCode(t, err, domain.CodeChallengeClosed)
	wantCode(t, e.verifyPhone(t, f, code), domain.CodeChallengeClosed)
	if email, phone := e.value(t, e.plainID, "email"), e.value(t, e.plainID, "phone"); email != enrolEmail || phone != "" {
		t.Errorf("email %q, phone %q; want both as before", email, phone)
	}
	for id, p := range map[uuid.UUID]flow.Purpose{s.FlowID: flow.PurposeEmailChangeNew, f.FlowID: flow.PurposePhoneChange} {
		if ch := e.challenge(t, id, p); !ch.Closed || ch.Secret != nil {
			t.Errorf("the %s secret is not closed and erased (I-5)", p)
		}
	}
}

// TestPasswordResetCancelsChanges: the same for a reset.
func TestPasswordResetCancelsChanges(t *testing.T) {
	t.Parallel()
	e := newRecoveryEnv(t)
	mine := e.openChanges(t, e.accountID)
	token, s := e.started(t, mfaEmail)
	if err := e.complete(t, s.FlowID, token, newPassword, recoveryValue(mfaCodes[0]), nil); err != nil {
		t.Fatal(err)
	}
	e.wantPasswordChanged(t, mine)
}

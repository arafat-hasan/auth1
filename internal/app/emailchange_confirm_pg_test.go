package app_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

const emailConfirm = "email_change.confirm"

// TestT6Required (T-6): with confirm_old required the change applies only after both addresses
// confirmed, in either order, and one address confirming twice does not stand for the other.
func TestT6Required(t *testing.T) {
	t.Parallel()
	for _, order := range [][2]flow.Purpose{
		{flow.PurposeEmailChangeNew, flow.PurposeEmailChangeOld},
		{flow.PurposeEmailChangeOld, flow.PurposeEmailChangeNew},
	} {
		t.Run(string(order[0])+" first", func(t *testing.T) {
			t.Parallel()
			e := newIdentifierEnv(t)
			s := e.mustStartEmail(t, newEmail)
			oldID := e.identifierID(t, e.plainID, "email")
			first, second := e.secret(t, s.FlowID, order[0]), e.secret(t, s.FlowID, order[1])

			got, err := e.link(t, first)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(app.LinkConfirmed{Purpose: order[0], FlowID: s.FlowID}, got); diff != "" {
				t.Errorf("first confirmation (-want +got):\n%s", diff)
			}
			_, err = e.link(t, first)
			wantCode(t, err, domain.CodeChallengeClosed)
			if v := e.value(t, e.plainID, "email"); v != enrolEmail || len(e.changedEvents(t, e.plainID)) != 0 {
				t.Fatalf("one address confirmed, and the email is %q", v)
			}

			got, err = e.link(t, second)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(app.LinkConfirmed{Purpose: order[1], FlowID: s.FlowID, Complete: true}, got); diff != "" {
				t.Errorf("second confirmation (-want +got):\n%s", diff)
			}
			e.applied(t, e.plainID, "email", newEmail, oldID)
			if end := e.flowEnd(t, s.FlowID); end != "completed" {
				t.Errorf("flow %s; want completed", end)
			}
			e.leaksNothing(t, []error{err}, enrolEmail, newEmail)
		})
	}
}

// applied checks a change of id's identifier of type typ to value, from the identifier old (none
// when nil): the new one verified and current, the old one retired, and one event naming both.
func (e *identifierEnv) applied(t *testing.T, id uuid.UUID, typ, value string, old uuid.UUID) {
	t.Helper()
	if v := e.value(t, id, typ); v != value {
		t.Errorf("%s is %q; want the new value", typ, v)
	}
	now := e.identifierID(t, id, typ)
	want := map[string]any{"account_id": id.String(), "identifier_type": typ, "identifier_id": now.String(),
		"actor": map[string]any{"kind": "account", "id": id.String()}}
	if old != uuid.Nil {
		want["previous_identifier_id"] = old.String()
		if n := e.count(t, "SELECT count(*) FROM identifiers WHERE id = ? AND retired_at IS NOT NULL", old); n != 1 {
			t.Error("the old identifier is not retired")
		}
	}
	if diff := cmp.Diff([]map[string]any{want}, e.changedEvents(t, id)); diff != "" {
		t.Errorf("events (-want +got):\n%s", diff)
	}
}

// TestT6Notify (T-6): with notify the new address alone applies the change, and the old address,
// retired by then, gets the notice and still resolves for it.
func TestT6Notify(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t, withNotify)
	s := e.mustStartEmail(t, newEmail)
	oldID := e.identifierID(t, e.plainID, "email")
	got, err := e.link(t, e.secret(t, s.FlowID, flow.PurposeEmailChangeNew))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(app.LinkConfirmed{Purpose: flow.PurposeEmailChangeNew, FlowID: s.FlowID, Complete: true}, got); diff != "" {
		t.Errorf("confirmation (-want +got):\n%s", diff)
	}
	e.applied(t, e.plainID, "email", newEmail, oldID)
	if diff := cmp.Diff([]string{enrolEmail}, e.changedNotices(t)); diff != "" {
		t.Errorf("the notice's recipients (-want +got):\n%s", diff)
	}
	if vars := e.notices(t, "notice_identifier_changed"); len(vars) != 1 || vars[0]["type"] != "email" || vars[0]["occurred_at"] == nil {
		t.Errorf("notice variables %v", vars)
	}
	e.appliedAudit(t, emailConfirm, e.plainID, "email", oldID)
	a := e.last(t, emailConfirm)
	if a["outcome"] != "success" || a["complete"] != true || a["flow_id"] != s.FlowID.String() {
		t.Errorf("audit %v", a)
	}
}

// TestEmailAdded: an account with no email gains one; the event names no previous identifier, and
// no notice is due.
func TestEmailAdded(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	e.exec(t, "UPDATE identifiers SET retired_at = now() WHERE account_id = ?", e.plainID)
	s := e.mustStartEmail(t, newEmail)
	if _, err := e.link(t, e.secret(t, s.FlowID, flow.PurposeEmailChangeNew)); err != nil {
		t.Fatal(err)
	}
	e.applied(t, e.plainID, "email", newEmail, uuid.Nil)
	if n := e.changedNotices(t); n != nil {
		t.Errorf("notices to %v; want none", n)
	}
	if a := e.last(t, emailConfirm); a["notice_skipped"] == nil {
		t.Errorf("audit %v; want notice_skipped", a)
	}
}

// TestEmailChangeTaken: a value another account verified first is IDENTIFIER_TAKEN; the old email
// stays current and verified, the link is used and the flow ends (P-2).
func TestEmailChangeTaken(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t, withNotify)
	s := e.mustStartEmail(t, newEmail)
	token, oldID := e.secret(t, s.FlowID, flow.PurposeEmailChangeNew), e.identifierID(t, e.plainID, "email")
	e.exec(t, "UPDATE identifiers SET value_bidx = ? WHERE account_id = ?", e.index(t, "email", newEmail), e.accountID)
	_, err := e.link(t, token)
	wantCode(t, err, domain.CodeIdentifierTaken)
	if v := e.value(t, e.plainID, "email"); v != enrolEmail || e.identifierID(t, e.plainID, "email") != oldID {
		t.Errorf("email is %q; want the old one kept", v)
	}
	if ch := e.challenge(t, s.FlowID, flow.PurposeEmailChangeNew); !ch.Consumed || ch.Secret != nil {
		t.Error("the link is not consumed and erased")
	}
	if end := e.flowEnd(t, s.FlowID); end != "identifier_taken" {
		t.Errorf("flow %s; want identifier_taken", end)
	}
	if evs, ns := e.changedEvents(t, e.plainID), e.changedNotices(t); evs != nil || ns != nil {
		t.Errorf("events %v, notices %v; want none", evs, ns)
	}
	if a := e.last(t, emailConfirm); a["outcome"] != "failure" || a["code"] != "IDENTIFIER_TAKEN" {
		t.Errorf("audit %v", a)
	}
	_, again := e.link(t, token)
	wantCode(t, again, domain.CodeChallengeClosed)
	e.leaksNothing(t, []error{err, again}, enrolEmail, newEmail)
}

// index is the blind index of a value.
func (e *identifierEnv) index(t *testing.T, typ, value string) []byte {
	t.Helper()
	b, err := e.bidx.Compute(typ, []byte(value))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// together runs each fn at the same moment and returns their errors.
func together(fns ...func() error) []error {
	errs, gate := make([]error, len(fns)), make(chan struct{})
	var wg sync.WaitGroup
	for i, fn := range fns {
		wg.Go(func() {
			<-gate
			errs[i] = fn()
		})
	}
	close(gate)
	wg.Wait()
	return errs
}

// TestEmailChangeRace: of two accounts confirming one value at once, one gets it and the other
// IDENTIFIER_TAKEN, keeping its old email (I-1).
func TestEmailChangeRace(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t, withNotify)
	olds := map[uuid.UUID]string{e.plainID: enrolEmail, e.newAccount(t, "third@example.org", false): "third@example.org"}
	var accounts []uuid.UUID
	var confirm []func() error
	for id := range olds {
		cur, _ := e.browser(t, id)
		s, err := e.change.StartEmail(t.Context(), cur, app.StartChange{Proof: proof(mfaPassword), NewValue: newEmail, Meta: changeMeta})
		if err != nil {
			t.Fatal(err)
		}
		e.exec(t, "UPDATE challenge_sends SET sent_at = now() - interval '5 minutes'")
		token := e.secret(t, s.FlowID, flow.PurposeEmailChangeNew)
		accounts = append(accounts, id)
		confirm = append(confirm, func() error { _, err := e.link(t, token); return err })
	}
	errs := together(confirm...)
	won := 0
	for i, id := range accounts {
		v := e.value(t, id, "email")
		switch {
		case errs[i] == nil && v == newEmail:
			won++
		case hasDomainCode(errs[i], domain.CodeIdentifierTaken) && v == olds[id]:
		default:
			t.Errorf("answer %v with the email %q", errs[i], v)
		}
	}
	if won != 1 {
		t.Errorf("%d accounts got the value; want 1", won)
	}
}

// TestEmailChangeBothLinksAtOnce: both links, each twice, at once apply the change once.
func TestEmailChangeBothLinksAtOnce(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	s := e.mustStartEmail(t, newEmail)
	oldID := e.identifierID(t, e.plainID, "email")
	var fns []func() error
	for _, p := range []flow.Purpose{flow.PurposeEmailChangeOld, flow.PurposeEmailChangeNew} {
		token := e.secret(t, s.FlowID, p)
		fn := func() error { _, err := e.link(t, token); return err }
		fns = append(fns, fn, fn)
	}
	ok := 0
	for _, err := range together(fns...) {
		if err == nil {
			ok++
		} else if !hasDomainCode(err, domain.CodeChallengeClosed) {
			t.Errorf("%v; want nil or CHALLENGE_CLOSED", err)
		}
	}
	if ok != 2 {
		t.Errorf("%d confirmations accepted; want one per link", ok)
	}
	e.applied(t, e.plainID, "email", newEmail, oldID)
	if n := e.changedNotices(t); len(n) != 1 {
		t.Errorf("%d notices; want 1", len(n))
	}
}

// TestEmailChangeLinkOnce: a link found open but used before the locks were taken is
// CHALLENGE_CLOSED and writes nothing.
func TestEmailChangeLinkOnce(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	s := e.mustStartEmail(t, newEmail)
	token := e.secret(t, s.FlowID, flow.PurposeEmailChangeNew)
	hash := sha256.Sum256(token)
	f, link, err := e.flows.FindLink(t.Context(), hash[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.link(t, token); err != nil {
		t.Fatal(err)
	}
	before := tables(t, e.su)
	_, err = e.change.ConfirmEmailLink(t.Context(), f, link, app.ConfirmLink{Token: token, IP: mfaIP})
	wantCode(t, err, domain.CodeChallengeClosed)
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a used link changed the tables:\n%s", diff)
	}
}

// TestEmailChangeStatus: a restricted account's link is CHALLENGE_CLOSED and changes nothing; it
// works again once the account is reinstated (P-4).
func TestEmailChangeStatus(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"suspended", "banned"} {
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			e := newIdentifierEnv(t, withNotify)
			s := e.mustStartEmail(t, newEmail)
			token := e.secret(t, s.FlowID, flow.PurposeEmailChangeNew)
			e.exec(t, "UPDATE accounts SET status = ?, status_reason = 'admin_action' WHERE id = ?", status, e.plainID)
			before := tables(t, e.su)
			_, err := e.link(t, token)
			wantCode(t, err, domain.CodeChallengeClosed)
			if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
				t.Errorf("the refusal changed the tables:\n%s", diff)
			}
			e.refusedAudit(t, emailConfirm, s.FlowID, domain.CodeChallengeClosed)
			e.exec(t, "UPDATE accounts SET status = 'active', status_reason = NULL WHERE id = ?", e.plainID)
			if _, err := e.link(t, token); err != nil {
				t.Errorf("after reinstatement: %v", err)
			}
		})
	}
}

// TestEmailChangeOldNoLongerCurrent: under required, the address asked to confirm must still be the
// account's email.
func TestEmailChangeOldNoLongerCurrent(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t)
	s := e.mustStartEmail(t, newEmail)
	token := e.secret(t, s.FlowID, flow.PurposeEmailChangeNew)
	e.exec(t, "UPDATE identifiers SET retired_at = now() WHERE account_id = ?", e.plainID)
	_, err := e.link(t, token)
	wantCode(t, err, domain.CodeChallengeClosed)
}

// failOutbox fails every event.
type failOutbox struct{ app.OutboxWriter }

var errOutbox = errors.New("outbox down")

func (failOutbox) Event(context.Context, string, uuid.UUID, any) error { return errOutbox }

// TestEmailChangeRollsBack: a failure while applying leaves the change as it was, to be confirmed
// again.
func TestEmailChangeRollsBack(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t, withNotify, func(e *identifierEnv) { e.ideps.Outbox = failOutbox{e.ideps.Outbox} })
	s := e.mustStartEmail(t, newEmail)
	token := e.secret(t, s.FlowID, flow.PurposeEmailChangeNew)
	before := tables(t, e.su)
	if _, err := e.link(t, token); !errors.Is(err, errOutbox) {
		t.Fatalf("%v; want the outbox's error", err)
	}
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a failure changed the tables:\n%s", diff)
	}
}

// failSavepoints reports every savepoint whose fn failed as not rolled back.
type failSavepoints struct{ app.Savepoints }

func (s failSavepoints) Savepoint(ctx context.Context, fn func(context.Context) error) error {
	if err := s.Savepoints.Savepoint(ctx, fn); err != nil {
		return errors.Join(err, app.ErrSavepointRollback)
	}
	return nil
}

// TestEmailChangeRollbackFailed: a savepoint that cannot roll back is a fault, not
// IDENTIFIER_TAKEN, which would be answered as a 409 and not logged; nothing is written.
func TestEmailChangeRollbackFailed(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t, withNotify, func(e *identifierEnv) { e.ideps.Savepoints = failSavepoints{e.ideps.Savepoints} })
	s := e.mustStartEmail(t, newEmail)
	token := e.secret(t, s.FlowID, flow.PurposeEmailChangeNew)
	e.exec(t, "UPDATE identifiers SET value_bidx = ? WHERE account_id = ?", e.index(t, "email", newEmail), e.accountID)
	before := tables(t, e.su)
	_, err := e.link(t, token)
	if de := (*domain.Error)(nil); !errors.Is(err, app.ErrSavepointRollback) || errors.As(err, &de) {
		t.Errorf("%v; want ErrSavepointRollback and no domain error", err)
	}
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("a failure changed the tables:\n%s", diff)
	}
}

// TestConfirmLinkDispatch: each link counts once in L-12, whichever flow it belongs to, and a
// link of a password reset is still not one of this endpoint's.
func TestConfirmLinkDispatch(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t, withNotify)
	s := e.mustStartEmail(t, newEmail)
	before := e.limiter.Hits(app.RuleVerifyIP, app.IPKey(mfaIP))
	if _, err := e.link(t, e.secret(t, s.FlowID, flow.PurposeEmailChangeNew)); err != nil {
		t.Fatal(err)
	}
	if n := e.limiter.Hits(app.RuleVerifyIP, app.IPKey(mfaIP)) - before; n != 1 {
		t.Errorf("L-12 counted %d; want 1", n)
	}
	again := e.mustStartEmail(t, "again@example.net")
	token := e.secret(t, again.FlowID, flow.PurposeEmailChangeNew)
	e.exec(t, "UPDATE challenges SET purpose = 'reset_link' WHERE flow_id = ?", again.FlowID)
	_, err := e.link(t, token)
	wantCode(t, err, domain.CodeChallengeClosed)
}

func TestConfirmEmailLinkOrigin(t *testing.T) {
	t.Parallel()
	e := newIdentifierEnv(t, withNotify)
	s := e.mustStartEmail(t, newEmail)
	cmd := app.ConfirmLink{Token: e.secret(t, s.FlowID, flow.PurposeEmailChangeNew), Origin: otherOrigin, IP: mfaIP}
	refusedOrigin(t, e.su, emailConfirm, func() error {
		_, err := e.reg.ConfirmLink(t.Context(), cmd)
		return err
	})
	cmd.Origin = webOrigin
	if _, err := e.reg.ConfirmLink(t.Context(), cmd); err != nil {
		t.Errorf("web's own origin: %v", err)
	}
}

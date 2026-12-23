package app_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// accept accepts the account's invitation by its link, with the phone when it is not empty.
func (e *inviteEnv) accept(t *testing.T, id uuid.UUID, phone string) registration {
	t.Helper()
	cmd := acceptCmd(e.token(t, id))
	if phone != "" {
		cmd.Identifiers = map[string]string{"phone": phone}
	}
	s, err := e.inv.Accept(t.Context(), cmd)
	if err != nil {
		t.Fatal(err)
	}
	return registration{flowID: s.FlowID, handle: s.Handle, accountID: id}
}

// TestUnacceptedInvitationCannotAdvance: until an invitation is accepted, verify, resend and
// complete are CHALLENGE_CLOSED and change nothing, before a resume and after one, which has
// verified the email: pending_types may be empty while the account has no password (P-9).
func TestUnacceptedInvitationCannotAdvance(t *testing.T) {
	t.Parallel()
	for name, phone := range map[string]bool{"email only": false, "phone required": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newInviteEnv(t, phone)
			fresh := e.invite(t, "web", "fresh@example.org")
			e.exec(t, "UPDATE flows SET handle_hash = ? WHERE account_id = ?", hashOf("known"), fresh)
			resumed := e.invite(t, "web", inviteEmail)
			c := e.resume(t, resumed, inviteEmail)
			for state, r := range map[string]registration{
				"fresh":   {flowID: e.flowOf(t, fresh).ID, handle: flow.Secret("known"), accountID: fresh},
				"resumed": {flowID: c.FlowID, handle: c.Handle, accountID: resumed},
			} {
				// A verification challenge nobody should have, so that only the acceptance rule refuses.
				e.exec(t, `INSERT INTO challenges SELECT (jsonb_populate_record(c, jsonb_build_object(
					'id', gen_random_uuid(), 'purpose', 'verify_identifier', 'method', 'email_code', 'secret_mac', '\x01'::bytea))).*
					FROM challenges c WHERE c.flow_id = ? AND c.purpose = 'invitation'`, r.flowID)
				e.exec(t, "UPDATE identifiers SET verified_at = NULL WHERE account_id = ?", r.accountID)
				e.exec(t, `UPDATE flows SET state = jsonb_set(state, '{pending_types}', '["email"]') WHERE id = ?`, r.flowID)
				e.age(t)
				before := tables(t, e.su)
				_, err := e.reg.VerifyCode(t.Context(), app.VerifyRegistrationCode{FlowID: r.flowID, Handle: r.handle,
					IdentifierType: "email", Code: flow.Secret("123456"), IP: mfaIP})
				checkDomainCode(t, state+": verify", err, domain.CodeChallengeClosed)
				err = e.reg.Resend(t.Context(), app.ResendRegistration{FlowID: r.flowID, Handle: r.handle, IdentifierType: "email", IP: mfaIP})
				checkDomainCode(t, state+": resend", err, domain.CodeChallengeClosed)
				_, err = e.complete(t, r)
				checkDomainCode(t, state+": complete with a pending type", err, domain.CodeChallengeClosed)
				if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
					t.Errorf("%s: tables changed:\n%s", state, diff)
				}
				e.exec(t, `UPDATE flows SET state = jsonb_set(state, '{pending_types}', '[]') WHERE id = ?`, r.flowID)
				before = tables(t, e.su)
				_, err = e.complete(t, r)
				checkDomainCode(t, state+": complete with none", err, domain.CodeChallengeClosed)
				if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
					t.Errorf("%s: tables changed:\n%s", state, diff)
				}
			}
		})
	}
}

// TestUnacceptedInvitationVerificationLink: nor can a verification link advance it.
func TestUnacceptedInvitationVerificationLink(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	id := e.invite(t, "web", inviteEmail)
	token := e.token(t, id)
	e.exec(t, "UPDATE challenges SET purpose = 'verify_identifier' WHERE flow_id = ?", e.flowOf(t, id).ID)
	before := tables(t, e.su)
	_, err := e.reg.ConfirmLink(t.Context(), app.ConfirmLink{Token: token, IP: mfaIP})
	checkDomainCode(t, "ConfirmLink", err, domain.CodeChallengeClosed)
	if diff := cmp.Diff(before, tables(t, e.su)); diff != "" {
		t.Errorf("tables changed:\n%s", diff)
	}
}

// TestCompleteInvitation (T-21): completing grants the invited roles, not the client's defaults,
// keeping who granted them; emits account.registered as "invitation"; and signs in on an optional
// client, or leads to enrolment, without a session, on a required one.
func TestCompleteInvitation(t *testing.T) {
	t.Parallel()
	for client, required := range map[string]bool{"web": false, "secure": true} {
		t.Run(client, func(t *testing.T) {
			t.Parallel()
			e := newInviteEnv(t, true)
			e.regOpts.Clients[client] = app.RegistrationClient{ID: client, SelfRegistration: true, DefaultRoles: []string{"auditor"}}
			e.build(t)
			cmd := inviteCmd(client, inviteEmail)
			cmd.Roles = []string{"member", "admin"}
			res, err := e.create(t, write("k", "a"), cmd)
			if err != nil || res.err != nil {
				t.Fatal(err, res.err)
			}
			r := e.accept(t, res.rec.ID, invitePhone)
			_, err = e.complete(t, r)
			checkDomainCode(t, "complete before the phone", err, domain.CodeVerificationIncomplete)
			if a, _ := e.repo.Get(t.Context(), r.accountID); a.Status != account.StatusPending {
				t.Fatalf("status = %s; want pending until the phone is verified", a.Status)
			}
			if _, err := e.reg.VerifyCode(t.Context(), app.VerifyRegistrationCode{FlowID: r.flowID, Handle: r.handle,
				IdentifierType: "phone", Code: e.challenge(t, r.accountID, "verify_identifier", "phone").Secret, IP: mfaIP}); err != nil {
				t.Fatal(err)
			}
			got, err := e.complete(t, r)
			if err != nil {
				t.Fatal(err)
			}
			sessions := e.count(t, "SELECT count(*) FROM sessions WHERE account_id = ?", r.accountID)
			if required && (got.Step == nil || got.Step.Code != app.StepMFAEnrolmentRequired || sessions != 0) {
				t.Errorf("complete = %+v with %d sessions; want the enrolment step and none", got.Step, sessions)
			}
			if !required && (got.Tokens == nil || sessions != 1) {
				t.Errorf("complete = %+v with %d sessions; want tokens and one", got, sessions)
			}
			row := e.accountRow(t, r.accountID)
			if diff := cmp.Diff([]string{"admin", "member"}, row.Roles); diff != "" || row.Status != "active" {
				t.Errorf("account %+v; want active with the invited roles", row)
			}
			roles, _ := e.repo.Roles(t.Context(), r.accountID)
			for _, role := range roles {
				if role.GrantedBy != "service:"+ctlCaller {
					t.Errorf("role %s granted by %q after completion; want service:%s", role.Name, role.GrantedBy, ctlCaller)
				}
			}
			evs := e.events(t, r.accountID, "account.registered")
			if len(evs) != 1 {
				t.Fatalf("%d account.registered; want 1", len(evs))
			}
			want := map[string]any{"account_id": r.accountID.String(), "client_id": "invitation", "roles": []any{"admin", "member"},
				"locale": "en-GB", "actor": map[string]any{"kind": "account", "id": r.accountID.String()}}
			if diff := cmp.Diff(want, evs[0].Data); diff != "" {
				t.Errorf("account.registered (-want +got):\n%s", diff)
			}
		})
	}
}

// TestCompleteInvitationRolesNotPermitted: roles the client no longer allows refuse the
// completion, as a registration's would.
func TestCompleteInvitationRolesNotPermitted(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	cmd := inviteCmd("admin", inviteEmail)
	cmd.Roles = []string{"admin"}
	res, err := e.create(t, write("k", "a"), cmd)
	if err != nil || res.err != nil {
		t.Fatal(err, res.err)
	}
	r := e.accept(t, res.rec.ID, "")
	e.exec(t, `UPDATE flows SET state = jsonb_set(state, '{roles}', '["member"]') WHERE id = ?`, r.flowID)
	_, err = e.complete(t, r)
	checkDomainCode(t, "complete", err, domain.CodeRoleNotPermitted)
	if row := e.accountRow(t, r.accountID); row.Status != "pending" {
		t.Errorf("status = %s; want pending", row.Status)
	}
}

// TestResumeLinkOfInvitation: a resume by link says whether the invitation was accepted, and an
// unaccepted one is never complete, though its email is verified (P-8).
func TestResumeLinkOfInvitation(t *testing.T) {
	t.Parallel()
	e := newInviteEnv(t, false)
	id := e.invite(t, "web", inviteEmail)
	c := e.resume(t, id, inviteEmail)
	if c.Accepted == nil || *c.Accepted || c.Complete || len(c.PendingTypes) != 0 {
		t.Errorf("resumed = %+v; want not accepted, not complete, nothing pending", c)
	}
	e.accept(t, id, "")
	c = e.resume(t, id, inviteEmail)
	if c.Accepted == nil || !*c.Accepted || !c.Complete {
		t.Errorf("resumed after acceptance = %+v; want accepted and complete", c)
	}
	r := e.start(t, "web", "registrant@example.org")
	link, err := e.reg.ConfirmLink(t.Context(), app.ConfirmLink{Token: e.challenge(t, r.accountID, "verify_identifier", "email").Secret, IP: mfaIP})
	if err != nil || link.Accepted != nil || !link.Complete {
		t.Errorf("a registration's link = %+v, %v; want no accepted", link, err)
	}
}

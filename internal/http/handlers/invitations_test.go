package handlers_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/http/handlers"
	"github.com/arafat-hasan/auth1/internal/http/problem"
	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

// fakeInvitations records each command and answers as app.Invitations does.
type fakeInvitations struct {
	fakeControl
	created  *app.CreateInvitation
	accepted *app.AcceptInvitation
	started  app.RegistrationStarted
	err      error
}

func (f *fakeInvitations) Create(_ context.Context, w app.ServiceWrite, cmd app.CreateInvitation, render app.RenderRecord) (app.IdempotentResponse, error) {
	f.created = &cmd
	return f.record(w, render)
}

func (f *fakeInvitations) Accept(_ context.Context, cmd app.AcceptInvitation) (app.RegistrationStarted, error) {
	f.accepted = &cmd
	return f.started, f.err
}

func invitationRig(t *testing.T, f handlers.Invitations) http.Handler {
	t.Helper()
	return serviceRig(t, func(api *handlers.API, pw *problem.Writer) {
		if f != nil {
			api.WithInvitations(f, pw)
		}
	})
}

// invitationPost is a request to path with body, as the service caller for a creation.
func invitationPost(path, body string) *http.Request {
	if path == "/v1/invitations" {
		r := controlRequest(http.MethodPost, "x", body)
		r.URL.Path, r.RequestURI = path, path
		return r
	}
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return r
}

// served serves r and returns the status and body, checked against the contract.
func served(t *testing.T, v *apitest.Validator, h http.Handler, r *http.Request) (int, http.Header, map[string]any) {
	t.Helper()
	resp := v.Serve(t, h, r)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("body %s: %v", raw, err)
	}
	return resp.StatusCode, resp.Header, body
}

func TestCreateInvitationHandler(t *testing.T) {
	t.Parallel()
	f := &fakeInvitations{fakeControl: fakeControl{rec: app.DirectoryRecord{ID: dirAcc1, DisplayName: "Ada",
		Status: account.StatusPending, Roles: []string{"user"}, Locale: "en", Version: 1}}}
	status, _, body := served(t, apitest.New(t), invitationRig(t, f), invitationPost("/v1/invitations",
		`{"email":"ada@example.org","display_name":"Ada","client_id":"web","roles":["user","admin"],"locale":"en"}`))
	f.checkWrite(t)
	want := &app.CreateInvitation{Email: "ada@example.org", DisplayName: "Ada", ClientID: "web", Roles: []string{"user", "admin"}, Locale: "en"}
	if diff := cmp.Diff(want, f.created); diff != "" {
		t.Errorf("command (-want +got):\n%s", diff)
	}
	if _, ok := body["identifiers"]; ok || status != http.StatusCreated || body["status"] != "pending" || body["account_id"] != dirAcc1.String() {
		t.Errorf("%d %v; want 201 and the record without identifiers (P-12)", status, body)
	}
}

// TestCreateInvitationRefusals: a refusal keeps its status, and one by the send limits is a 429
// with its Retry-After, which leaves the key free (P-5).
func TestCreateInvitationRefusals(t *testing.T) {
	t.Parallel()
	v := apitest.New(t)
	const body = `{"email":"ada@example.org","display_name":"Ada","client_id":"web","roles":["user"]}`
	for code, want := range map[domain.Code]int{domain.CodeIdentifierTaken: 409, domain.CodeRoleUnknown: 422, domain.CodeIdentifierNotAllowed: 422} {
		f := &fakeInvitations{fakeControl: fakeControl{refusal: &domain.Error{Code: code}}}
		if status, _, got := served(t, v, invitationRig(t, f), invitationPost("/v1/invitations", body)); status != want || got["code"] != string(code) {
			t.Errorf("%s: %d %v; want %d", code, status, got, want)
		}
	}
	limited := &domain.Error{Code: domain.CodeResendTooSoon, RetryAfter: 42 * time.Second}
	f := &fakeInvitations{fakeControl: fakeControl{fail: limited}}
	if status, h, got := served(t, v, invitationRig(t, f), invitationPost("/v1/invitations", body)); status != 429 || h.Get("Retry-After") != "42" {
		t.Errorf("%d %v, Retry-After %q; want 429 and 42", status, got, h.Get("Retry-After"))
	}
}

func TestAcceptInvitationHandler(t *testing.T) {
	t.Parallel()
	v := apitest.New(t)
	token, handle := strings.Repeat("t", 43), strings.Repeat("h", 43)
	flowID := uuid.MustParse("0199b3a2-0000-7000-8000-0000000000aa")
	started := app.RegistrationStarted{FlowID: flowID, Handle: flow.Secret(strings.Repeat("n", 43)), PendingTypes: []string{},
		ExpiresAt: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)}
	for name, tc := range map[string]struct {
		body string
		want app.AcceptInvitation
	}{
		"link": {`{"token":"` + token + `","password":"a long password","locale":"en","identifiers":{"phone":"+447400123456"}}`,
			app.AcceptInvitation{Token: flow.Secret(token), Password: flow.Secret("a long password"), Locale: "en", Identifiers: map[string]string{"phone": "+447400123456"}}},
		"resumed": {`{"flow_id":"` + flowID.String() + `","handle":"` + handle + `","password":"a long password"}`,
			app.AcceptInvitation{FlowID: flowID, Handle: flow.Secret(handle), Password: flow.Secret("a long password")}},
	} {
		f := &fakeInvitations{started: started}
		r := invitationPost("/v1/invitations/accept", tc.body)
		r.RemoteAddr = "192.0.2.7:4000"
		status, _, body := served(t, v, invitationRig(t, f), r)
		if f.accepted == nil {
			t.Fatalf("%s: not called: %d %v", name, status, body)
		}
		got := *f.accepted
		if got.IP.String() != "192.0.2.7" {
			t.Errorf("%s: IP %s", name, got.IP)
		}
		got.IP = tc.want.IP
		if string(got.Token) != string(tc.want.Token) || string(got.Handle) != string(tc.want.Handle) || string(got.Password) != string(tc.want.Password) ||
			got.FlowID != tc.want.FlowID || got.Locale != tc.want.Locale || !cmp.Equal(got.Identifiers, tc.want.Identifiers) {
			t.Errorf("%s: the command does not hold what was sent: %v", name, got)
		}
		if p, ok := body["pending_types"].([]any); status != 200 || !ok || len(p) != 0 || body["handle"] != strings.Repeat("n", 43) {
			t.Errorf("%s: %d %v", name, status, body)
		}
	}
}

// TestInvitationShape: a body outside the contract is 422, naming the field, before the use case:
// a creation uses no key.
func TestInvitationShape(t *testing.T) {
	t.Parallel()
	const create, accept = "/v1/invitations", "/v1/invitations/accept"
	id, tok := uuid.NewString(), strings.Repeat("t", 43)
	h := func(f *fakeInvitations) http.Handler { return invitationRig(t, f) }
	for _, tc := range []struct{ path, body, field string }{
		{create, `{"display_name":"Ada","client_id":"web","roles":["user"]}`, "email"},
		{create, `{"email":"a@example.org","client_id":"web","roles":["user"]}`, "display_name"},
		{create, `{"email":"a@example.org","display_name":"` + strings.Repeat("é", 101) + `","client_id":"web","roles":["user"]}`, "display_name"},
		{create, `{"email":"a@example.org","display_name":"Ada","roles":["user"]}`, "client_id"},
		{create, `{"email":"a@example.org","display_name":"Ada","client_id":"web"}`, "roles"},
		{create, `{"email":"a@example.org","display_name":"Ada","client_id":"web","roles":[]}`, "roles"},
		{create, `{"email":"a@example.org","display_name":"Ada","client_id":"web","roles":["user","user"]}`, "roles"},
		{create, `{"email":"a@example.org","display_name":"Ada","client_id":"web","roles":["No Such"]}`, "roles"},
		{accept, `{"token":"` + tok + `"}`, "password"},
		{accept, `{"password":"a long password"}`, "token"},
		{accept, `{"token":"","password":"a long password"}`, "token"},
		{accept, `{"token":"` + tok + `","flow_id":"` + id + `","handle":"` + tok + `","password":"a long password"}`, "token"},
		{accept, `{"token":"` + tok + `","handle":"` + tok + `","password":"a long password"}`, "token"},
		{accept, `{"flow_id":"` + id + `","password":"a long password"}`, "handle"},
		{accept, `{"handle":"` + tok + `","password":"a long password"}`, "flow_id"},
	} {
		f := &fakeInvitations{}
		rec := httptest.NewRecorder()
		h(f).ServeHTTP(rec, invitationPost(tc.path, tc.body))
		if rec.Code != 422 || !strings.Contains(rec.Body.String(), `"field":"`+tc.field+`"`) {
			t.Errorf("%s %s: %d %s; want 422 on %s", tc.path, tc.body, rec.Code, rec.Body, tc.field)
		}
		if f.created != nil || f.accepted != nil {
			t.Errorf("%s %s reached the use case", tc.path, tc.body)
		}
	}
	for path, body := range map[string]string{
		create: `{"email":"a@example.org","display_name":"Ada","client_id":"web","roles":["user"]}`,
		accept: `{"token":"` + tok + `","password":"a long password"}`,
	} {
		rec := httptest.NewRecorder()
		invitationRig(t, nil).ServeHTTP(rec, invitationPost(path, body))
		if rec.Code != 501 {
			t.Errorf("%s without invitations: %d; want 501", path, rec.Code)
		}
	}
}

// TestConfirmResumeLinkAccepted: the answer to a resume link says whether an invitation was accepted
// (P-8), and only then.
func TestConfirmResumeLinkAccepted(t *testing.T) {
	t.Parallel()
	no, handle := false, strings.Repeat("h", 43)
	for _, tc := range []struct {
		accepted *bool
		want     any
	}{{nil, nil}, {&no, false}} {
		reg := &fakeRegistration{link: app.LinkConfirmed{Purpose: "resume", FlowID: dirAcc1, Handle: flow.Secret(handle),
			PendingTypes: []string{}, Accepted: tc.accepted}}
		_, _, body := served(t, apitest.New(t), regRouter(t, reg),
			invitationPost("/v1/verification-links/confirm", `{"token":"`+strings.Repeat("t", 43)+`"}`))
		if body["accepted"] != tc.want {
			t.Errorf("accepted = %v; want %v", body["accepted"], tc.want)
		}
	}
}

package handlers_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/http/handlers"
	"github.com/arafat-hasan/auth1/internal/http/problem"
	"github.com/arafat-hasan/auth1/internal/testing/apitest"
)

// fakeSupport records the command and renders out or refusal, as app.SupportChange does.
type fakeSupport struct {
	fakeControl // for its write, calls and checkWrite
	cmd         app.StartSupportChange
	out         app.ChangeStarted
}

func (f *fakeSupport) Start(_ context.Context, w app.ServiceWrite, cmd app.StartSupportChange, render app.RenderChange) (app.IdempotentResponse, error) {
	f.cmd = cmd
	return f.record(w, func(_ app.DirectoryRecord, err error) (app.IdempotentResponse, error) { return render(f.out, err) })
}

func supportRig(t *testing.T, s handlers.SupportChange) http.Handler {
	t.Helper()
	return serviceRig(t, func(api *handlers.API, pw *problem.Writer) {
		if s != nil {
			api.WithSupportChange(s, pw)
		}
	})
}

const (
	changesOp   = "identifier-changes"
	supportBody = `{"client_id":"web","identifier":{"type":"email","value":"new@example.net"}}`
)

func TestSupportChangeHandler(t *testing.T) {
	t.Parallel()
	expires := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	f := &fakeSupport{out: app.ChangeStarted{FlowID: dirAcc1, Handle: flow.Secret("secret-handle"), ExpiresAt: expires}}
	resp := apitest.New(t).Serve(t, supportRig(t, f), controlRequest(http.MethodPost, changesOp, supportBody))
	defer func() { _ = resp.Body.Close() }()
	var body map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	f.checkWrite(t)
	if want := (app.StartSupportChange{AccountID: dirAcc1, ClientID: "web", Type: "email", Value: "new@example.net"}); f.cmd != want {
		t.Errorf("command for %s on %s, type %s; want the request's", f.cmd.AccountID, f.cmd.ClientID, f.cmd.Type)
	}
	// Whatever the use case gives, the caller never receives a handle.
	if diff := cmp.Diff(map[string]any{"flow_id": dirAcc1.String(), "expires_at": "2026-12-25T00:00:00Z"}, body); diff != "" || resp.StatusCode != 202 {
		t.Errorf("%d (-want +got):\n%s", resp.StatusCode, diff)
	}
}

// TestSupportChangeHandlerRefusals: each refusal answers its problem.
func TestSupportChangeHandlerRefusals(t *testing.T) {
	t.Parallel()
	v := apitest.New(t)
	for code, status := range map[domain.Code]int{domain.CodeNotFound: 404, domain.CodeStatusTransitionInvalid: 409,
		domain.CodeIdentifierTaken: 409, domain.CodeIdentifierNotAllowed: 422} {
		f := &fakeSupport{fakeControl: fakeControl{refusal: &domain.Error{Code: code}}}
		resp := v.Serve(t, supportRig(t, f), controlRequest(http.MethodPost, changesOp, supportBody))
		_ = resp.Body.Close()
		if resp.StatusCode != status {
			t.Errorf("%s: %d, want %d", code, resp.StatusCode, status)
		}
	}
	for want, fail := range map[int]error{429: &domain.Error{Code: domain.CodeResendTooSoon, RetryAfter: time.Minute}, 503: errors.New("database gone")} {
		f := &fakeSupport{fakeControl: fakeControl{fail: fail}}
		resp := v.Serve(t, supportRig(t, f), controlRequest(http.MethodPost, changesOp, supportBody))
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%v: %d, want %d", fail, resp.StatusCode, want)
		}
	}
}

// TestSupportChangeShape: a missing field is VALIDATION_FAILED before the use case.
func TestSupportChangeShape(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]string{
		`{}`:                  "client_id identifier",
		`null`:                "client_id identifier",
		`{"client_id":"web"}`: "identifier",
		`{"client_id":"web","identifier":{"value":"x@y.z"}}`: "identifier.type",
		`{"client_id":"web","identifier":{"type":"email"}}`:  "identifier.value",
	} {
		f := &fakeSupport{}
		w := httptest.NewRecorder()
		supportRig(t, f).ServeHTTP(w, controlRequest(http.MethodPost, changesOp, body))
		var got struct {
			Code   string
			Errors []struct{ Field, Code string }
		}
		_ = json.Unmarshal(w.Body.Bytes(), &got)
		var fields []string
		for _, e := range got.Errors {
			if e.Code == domain.FieldRequired {
				fields = append(fields, e.Field)
			}
		}
		if w.Code != 422 || got.Code != "VALIDATION_FAILED" || strings.Join(fields, " ") != want || f.calls != 0 {
			t.Errorf("%s: %d %s after %d calls, want 422 on %s", body, w.Code, w.Body, f.calls, want)
		}
	}
}

func TestSupportChangeStub(t *testing.T) {
	t.Parallel()
	w := httptest.NewRecorder()
	supportRig(t, nil).ServeHTTP(w, controlRequest(http.MethodPost, changesOp, supportBody))
	if w.Code != http.StatusNotImplemented {
		t.Errorf("status %d, want 501", w.Code)
	}
}

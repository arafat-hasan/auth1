package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/testing/fakes"
)

// fakeReferences is an in-memory app.ResolverStore. Values in it are open; it records the calls.
type fakeReferences struct {
	mu          sync.Mutex
	rows        map[string]app.DeliveryRow
	secrets     map[uuid.UUID]app.OpenSecret
	targets     map[uuid.UUID]string
	identifiers map[uuid.UUID]string
	retired     map[uuid.UUID]time.Duration // identifier id -> retired this long ago
	names       map[uuid.UUID]string
	err         error  // returned by every call when set
	failOn      string // when set, err is returned only by calls whose record starts with it
	calls       []string
}

func newFakeReferences() *fakeReferences {
	return &fakeReferences{
		rows: map[string]app.DeliveryRow{}, secrets: map[uuid.UUID]app.OpenSecret{},
		targets: map[uuid.UUID]string{}, identifiers: map[uuid.UUID]string{},
		retired: map[uuid.UUID]time.Duration{}, names: map[uuid.UUID]string{},
	}
}

func (f *fakeReferences) call(format string, args ...any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := fmt.Sprintf(format, args...)
	f.calls = append(f.calls, c)
	if f.failOn != "" && !strings.HasPrefix(c, f.failOn) {
		return nil
	}
	return f.err
}

func (f *fakeReferences) Request(_ context.Context, requestID string) (app.DeliveryRow, bool, error) {
	if err := f.call("request %s", requestID); err != nil {
		return app.DeliveryRow{}, false, err
	}
	r, ok := f.rows[requestID]
	return r, ok, nil
}

func (f *fakeReferences) ChallengeSecret(_ context.Context, id uuid.UUID) (app.OpenSecret, bool, error) {
	if err := f.call("secret %s", id); err != nil {
		return app.OpenSecret{}, false, err
	}
	s, ok := f.secrets[id]
	return s, ok, nil
}

func (f *fakeReferences) ChallengeTarget(_ context.Context, id uuid.UUID) (string, bool, error) {
	if err := f.call("target %s", id); err != nil {
		return "", false, err
	}
	v, ok := f.targets[id]
	return v, ok, nil
}

func (f *fakeReferences) Identifier(_ context.Context, id uuid.UUID, within time.Duration) (string, bool, error) {
	if err := f.call("identifier %s %s", id, within); err != nil {
		return "", false, err
	}
	v, ok := f.identifiers[id]
	if ago, retired := f.retired[id]; retired && (within <= 0 || ago >= within) {
		return "", false, nil
	}
	return v, ok, nil
}

func (f *fakeReferences) DisplayName(_ context.Context, id uuid.UUID) (string, bool, error) {
	if err := f.call("display-name %s", id); err != nil {
		return "", false, err
	}
	v, ok := f.names[id]
	return v, ok, nil
}

// resolverEnv is a resolver on a fake store with one sent challenge row: a code to an identifier.
type resolverEnv struct {
	store      *fakeReferences
	audit      *recordingAudit
	logs       *bytes.Buffer
	resolver   *app.Resolver
	ids        *fakes.IDs
	account    uuid.UUID
	identifier uuid.UUID
	challenge  uuid.UUID
	row        app.DeliveryRow
}

const week = 7 * 24 * time.Hour

func newResolverEnv(t *testing.T) *resolverEnv {
	t.Helper()
	e := &resolverEnv{store: newFakeReferences(), audit: &recordingAudit{}, logs: &bytes.Buffer{}, ids: fakes.NewIDs()}
	r, err := app.NewResolver(app.ResolverOptions{
		Store: e.store, Audit: e.audit, RetiredWindow: week,
		Links:  map[string]string{"web": "https://app.example.com/account/"},
		Logger: slog.New(slog.NewTextHandler(e.logs, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	e.resolver = r
	e.account, e.identifier, e.challenge = e.ids.New(), e.ids.New(), e.ids.New()
	e.store.identifiers[e.identifier] = "ada@example.org"
	e.store.secrets[e.challenge] = app.OpenSecret{Value: "123456", Purpose: flow.PurposeVerifyIdentifier, ClientID: "web"}
	e.row = e.sent(e.challenge.String()+":1", "auth.email_verification_code", app.IdentifierRef(e.identifier),
		map[string]any{"code": app.SecretRef(e.challenge)})
	return e
}

// sent stores a delivery row of the account under requestID.
func (e *resolverEnv) sent(requestID, typ, recipient string, vars map[string]any) app.DeliveryRow {
	row := app.DeliveryRow{ID: e.ids.New(), AccountID: e.account, Request: app.DeliveryRequest{
		RequestID: requestID, Type: typ, Channel: "email", Locale: "en", Recipient: recipient, Variables: vars,
	}}
	e.store.rows[requestID] = row
	return row
}

// notice stores a notice row (its request id is its row id) to recipient.
func (e *resolverEnv) notice(recipient string) app.DeliveryRow {
	id := e.ids.New()
	row := app.DeliveryRow{ID: id, AccountID: e.account, Request: app.DeliveryRequest{
		RequestID: id.String(), Type: "auth.notice_password_changed", Channel: "email", Locale: "en",
		Recipient: recipient, Variables: map[string]any{"how": "reset", "occurred_at": "2026-12-03T10:00:00Z"},
	}}
	e.store.rows[row.Request.RequestID] = row
	return row
}

func (e *resolverEnv) hook(t *testing.T, row app.DeliveryRow, refs ...string) app.Resolution {
	t.Helper()
	got, err := e.resolver.Hook(context.Background(), app.HookRequest{
		RequestID: row.Request.RequestID, Type: row.Request.Type, References: refs,
		CallerID: "notifier", OnBehalf: "ops:42",
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func checkValues(t *testing.T, got app.Resolution, want map[string]string) {
	t.Helper()
	if len(got.Values) != len(want) {
		t.Errorf("values = %v; want %v", got.Values, want)
		return
	}
	for k, v := range want {
		if got.Values[k] != v {
			t.Errorf("values = %v; want %v", got.Values, want)
			return
		}
	}
}

// TestResolverResolves: every reference of the row, open, resolves: the result is ok.
func TestResolverResolves(t *testing.T) {
	t.Parallel()
	e := newResolverEnv(t)
	recipient, code := app.IdentifierRef(e.identifier), app.SecretRef(e.challenge)
	got := e.hook(t, e.row, recipient, code)
	checkValues(t, got, map[string]string{recipient: "ada@example.org", code: "123456"})
	if got.Result != app.ResolveOK || got.Resolved != 2 || got.Omitted != 0 {
		t.Errorf("resolution = %+v; want ok 2/0", got)
	}
}

// TestResolverOnlyTheRowsReferences: a reference not in the named request is omitted, though its
// challenge is open and belongs to the same account (rule 1, I-20).
func TestResolverOnlyTheRowsReferences(t *testing.T) {
	t.Parallel()
	e := newResolverEnv(t)
	other := e.ids.New()
	e.store.secrets[other] = app.OpenSecret{Value: "654321", Purpose: flow.PurposeVerifyIdentifier, ClientID: "web"}
	e.sent(other.String()+":1", "auth.email_verification_code", app.IdentifierRef(e.identifier),
		map[string]any{"code": app.SecretRef(other)})
	foreign := []string{app.SecretRef(other), app.LinkRef(other), app.SecretRef(e.ids.New())}
	got := e.hook(t, e.row, append(foreign, app.SecretRef(e.challenge))...)
	checkValues(t, got, map[string]string{app.SecretRef(e.challenge): "123456"})
	if got.Result != app.ResolvePartial || got.Resolved != 1 || got.Omitted != 3 {
		t.Errorf("resolution = %+v; want partial 1/3", got)
	}
	for _, c := range e.store.calls {
		if strings.Contains(c, other.String()) {
			t.Errorf("store asked %q for a reference outside the request", c)
		}
	}
}

// TestResolverUnknownRequest: a request id auth1 did not send resolves nothing, and nothing else
// is read.
func TestResolverUnknownRequest(t *testing.T) {
	t.Parallel()
	e := newResolverEnv(t)
	got, err := e.resolver.Hook(context.Background(), app.HookRequest{
		RequestID: e.ids.New().String() + ":1", Type: e.row.Request.Type,
		References: []string{app.SecretRef(e.challenge)}, CallerID: "notifier",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Values) != 0 || got.Result != app.ResolveDenied || got.Omitted != 1 {
		t.Errorf("resolution = %+v; want denied, nothing", got)
	}
	if len(e.store.calls) != 1 {
		t.Errorf("store calls = %q; want the request lookup only", e.store.calls)
	}
	checkDeniedAudit(t, e, uuid.Nil)
}

// checkDeniedAudit checks that the one audit entry is a failed delivery.resolve on account.
func checkDeniedAudit(t *testing.T, e *resolverEnv, account uuid.UUID) {
	t.Helper()
	if len(e.audit.entries) != 1 {
		t.Fatalf("audit entries = %d; want 1", len(e.audit.entries))
	}
	if a := e.audit.entries[0]; a.Action != app.AuditDeliveryResolve || a.Outcome != app.OutcomeFailure ||
		a.AccountID != account || a.ActorID != "notifier" || a.Details["resolved"] != 0 || a.Details["omitted"] != 1 {
		t.Errorf("entry = %+v; want a failure on account %s", a, account)
	}
}

// TestResolverTypeMismatch: a type other than the row's is not the request auth1 sent.
func TestResolverTypeMismatch(t *testing.T) {
	t.Parallel()
	e := newResolverEnv(t)
	got, err := e.resolver.Hook(context.Background(), app.HookRequest{
		RequestID: e.row.Request.RequestID, Type: "auth.password_reset_link",
		References: []string{app.SecretRef(e.challenge)}, CallerID: "notifier",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Values) != 0 || got.Result != app.ResolveDenied {
		t.Errorf("resolution = %+v; want denied", got)
	}
	checkDeniedAudit(t, e, e.account)
}

// TestResolverClosed: a closed reference in the row is omitted; none open is denied.
func TestResolverClosed(t *testing.T) {
	t.Parallel()
	e := newResolverEnv(t)
	delete(e.store.secrets, e.challenge)
	got := e.hook(t, e.row, app.SecretRef(e.challenge))
	if len(got.Values) != 0 || got.Result != app.ResolveDenied || got.Resolved != 0 || got.Omitted != 1 {
		t.Errorf("resolution = %+v; want denied 0/1", got)
	}
	got = e.hook(t, e.row, app.SecretRef(e.challenge), app.IdentifierRef(e.identifier))
	if got.Result != app.ResolvePartial || got.Resolved != 1 || got.Omitted != 1 {
		t.Errorf("resolution = %+v; want partial 1/1", got)
	}
}

// TestResolverDuplicates: a reference given twice is resolved and counted once.
func TestResolverDuplicates(t *testing.T) {
	t.Parallel()
	e := newResolverEnv(t)
	code := app.SecretRef(e.challenge)
	got := e.hook(t, e.row, code, code, code)
	if got.Result != app.ResolveOK || got.Resolved != 1 || got.Omitted != 0 {
		t.Errorf("resolution = %+v; want ok 1/0", got)
	}
	if n := strings.Count(strings.Join(e.store.calls, "\n"), "secret "); n != 1 {
		t.Errorf("secret read %d times; want 1", n)
	}
}

// TestResolverLinks: a link is the flow's client's base, the purpose's path and the token in the
// fragment; an unknown client or a purpose without a link resolves nothing.
func TestResolverLinks(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		purpose flow.Purpose
		client  string
		want    string // "" for omitted
	}{
		{flow.PurposeVerifyIdentifier, "web", "https://app.example.com/account/verify#token=tok"},
		{flow.PurposeResume, "web", "https://app.example.com/account/verify#token=tok"},
		{flow.PurposeEmailChangeOld, "web", "https://app.example.com/account/verify#token=tok"},
		{flow.PurposeEmailChangeNew, "web", "https://app.example.com/account/verify#token=tok"},
		{flow.PurposeResetLink, "web", "https://app.example.com/account/reset#token=tok"},
		{flow.PurposeInvitation, "web", "https://app.example.com/account/invitation#token=tok"},
		{flow.PurposeSignIn, "web", ""},
		{flow.PurposeVerifyIdentifier, "gone", ""},
	} {
		t.Run(fmt.Sprintf("%s-%s", tc.purpose, tc.client), func(t *testing.T) {
			t.Parallel()
			e := newResolverEnv(t)
			c := e.ids.New()
			e.store.secrets[c] = app.OpenSecret{Value: "tok", Purpose: tc.purpose, ClientID: tc.client}
			row := e.sent(c.String()+":1", "auth.email_verification_link", app.IdentifierRef(e.identifier),
				map[string]any{"link": app.LinkRef(c)})
			got := e.hook(t, row, app.LinkRef(c))
			if got.Values[app.LinkRef(c)] != tc.want {
				t.Errorf("link = %q; want %q", got.Values[app.LinkRef(c)], tc.want)
			}
		})
	}
}

// TestResolverTargetAndDisplayName: a challenge target and a display name in the row resolve.
func TestResolverTargetAndDisplayName(t *testing.T) {
	t.Parallel()
	e := newResolverEnv(t)
	c := e.ids.New()
	e.store.targets[c] = "new@example.org"
	e.store.secrets[c] = app.OpenSecret{Value: "tok", Purpose: flow.PurposeInvitation, ClientID: "web"}
	e.store.names[e.account] = "Ada Lovelace"
	name := "auth1:display-name:" + e.account.String()
	row := e.sent(c.String()+":1", "auth.invitation_link", app.ChallengeTargetRef(c),
		map[string]any{"link": app.LinkRef(c), "display_name": name})
	got := e.hook(t, row, app.ChallengeTargetRef(c), name)
	checkValues(t, got, map[string]string{app.ChallengeTargetRef(c): "new@example.org", name: "Ada Lovelace"})
}

// TestResolverRetiredWindow: the retired-address window applies to a notice's recipient only
// (rule 3).
func TestResolverRetiredWindow(t *testing.T) {
	t.Parallel()
	e := newResolverEnv(t)
	e.store.retired[e.identifier] = time.Hour
	recipient := app.IdentifierRef(e.identifier)
	if got := e.hook(t, e.row, recipient); len(got.Values) != 0 {
		t.Errorf("a challenge row's retired recipient = %v; want omitted", got.Values)
	}
	n := e.notice(recipient)
	checkValues(t, e.hook(t, n, recipient), map[string]string{recipient: "ada@example.org"})
	e.store.retired[e.identifier] = 8 * 24 * time.Hour
	if got := e.hook(t, n, recipient); len(got.Values) != 0 {
		t.Errorf("a notice's recipient retired 8 days ago = %v; want omitted", got.Values)
	}
}

// TestResolverUnparsable: a reference in the row that does not parse is omitted.
func TestResolverUnparsable(t *testing.T) {
	t.Parallel()
	e := newResolverEnv(t)
	bad := []string{"auth1:secret:not-a-uuid", "auth1:unknown:" + e.challenge.String(), "plain"}
	row := e.sent("odd:1", "auth.odd", app.IdentifierRef(e.identifier),
		map[string]any{"a": bad[0], "b": bad[1], "c": bad[2]})
	got := e.hook(t, row, bad...)
	if len(got.Values) != 0 || got.Omitted != 3 {
		t.Errorf("resolution = %+v; want all omitted", got)
	}
}

// TestResolverAudit: each call is audited with counts and no value; a lost entry is logged and
// the answer still given.
func TestResolverAudit(t *testing.T) {
	t.Parallel()
	e := newResolverEnv(t)
	recipient, code := app.IdentifierRef(e.identifier), app.SecretRef(e.challenge)
	got := e.hook(t, e.row, recipient, code)
	if len(e.audit.entries) != 1 {
		t.Fatalf("audit entries = %d; want 1", len(e.audit.entries))
	}
	a := e.audit.entries[0]
	if a.Action != "delivery.resolve" || a.ActorKind != app.ActorService || a.ActorID != "notifier" ||
		a.OnBehalf != "ops:42" || a.AccountID != e.account || a.Outcome != app.OutcomeSuccess {
		t.Errorf("entry = %+v", a)
	}
	if a.Details["request_id"] != e.row.Request.RequestID || a.Details["resolved"] != 2 || a.Details["omitted"] != 0 {
		t.Errorf("details = %v", a.Details)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range got.Values {
		if bytes.Contains(raw, []byte(v)) {
			t.Errorf("audit entry %s holds a value", raw)
		}
	}

	e.hook(t, e.row, app.SecretRef(e.ids.New()))
	if a := e.audit.entries[1]; a.Outcome != app.OutcomeFailure {
		t.Errorf("denied entry = %+v; want failure", a)
	}

	e.audit.err = errors.New("audit table gone")
	if got := e.hook(t, e.row, code); got.Values[code] != "123456" {
		t.Errorf("with the audit lost: %+v", got)
	}
	if logs := e.logs.String(); !strings.Contains(logs, "audit write failed") || strings.Contains(logs, "123456") {
		t.Errorf("logs %q; want the lost entry logged, without values", logs)
	}
}

// TestResolverStoreFailure: the hook answers a store failure as itself (UNAVAILABLE stays
// UNAVAILABLE); the in-process resolver says ErrResolverUnavailable, so the send is retried.
func TestResolverStoreFailure(t *testing.T) {
	t.Parallel()
	e := newResolverEnv(t)
	e.store.err = fmt.Errorf("read: %w", &domain.Error{Code: domain.CodeUnavailable})
	_, err := e.resolver.Hook(context.Background(), app.HookRequest{
		RequestID: e.row.Request.RequestID, Type: e.row.Request.Type, References: []string{app.SecretRef(e.challenge)},
	})
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != domain.CodeUnavailable {
		t.Errorf("Hook = %v; want UNAVAILABLE", err)
	}
	if len(e.audit.entries) != 0 {
		t.Errorf("a store failure was audited: %+v", e.audit.entries)
	}
	if _, err := e.resolver.Resolve(context.Background(), e.row.Request.RequestID, []string{app.SecretRef(e.challenge)}); !errors.Is(err, app.ErrResolverUnavailable) {
		t.Errorf("Resolve = %v; want ErrResolverUnavailable", err)
	}
}

// TestResolverValueStoreFailure: a store failure on a value, after the row is found, is the
// call's error, never an omitted reference: the hook neither answers nor audits it, and the
// in-process resolver says ErrResolverUnavailable, so the send is retried.
func TestResolverValueStoreFailure(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"secret", "link", "target", "identifier", "display-name"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			e := newResolverEnv(t)
			c := e.ids.New()
			e.store.secrets[c] = app.OpenSecret{Value: "tok", Purpose: flow.PurposeInvitation, ClientID: "web"}
			e.store.targets[c] = "new@example.org"
			e.store.names[e.account] = "Ada Lovelace"
			name := "auth1:display-name:" + e.account.String()
			refs := map[string]string{
				"secret": app.SecretRef(c), "link": app.LinkRef(c), "target": app.ChallengeTargetRef(c),
				"identifier": app.IdentifierRef(e.identifier), "display-name": name,
			}
			row := e.sent(c.String()+":1", "auth.invitation_link", app.ChallengeTargetRef(c), map[string]any{
				"to": app.IdentifierRef(e.identifier), "code": app.SecretRef(c), "link": app.LinkRef(c), "display_name": name,
			})
			e.store.err = fmt.Errorf("read: %w", &domain.Error{Code: domain.CodeUnavailable})
			e.store.failOn = map[string]string{"link": "secret"}[kind]
			if e.store.failOn == "" {
				e.store.failOn = kind
			}
			// The failing reference comes last, so the others resolve before it.
			all := []string{app.IdentifierRef(e.identifier), name, app.ChallengeTargetRef(c), app.SecretRef(c)}
			all = append(slices.DeleteFunc(all, func(r string) bool { return r == refs[kind] }), refs[kind])
			_, err := e.resolver.Hook(context.Background(), app.HookRequest{
				RequestID: row.Request.RequestID, Type: row.Request.Type, References: all, CallerID: "notifier",
			})
			var de *domain.Error
			if !errors.As(err, &de) || de.Code != domain.CodeUnavailable {
				t.Errorf("Hook = %v; want UNAVAILABLE", err)
			}
			if len(e.audit.entries) != 0 {
				t.Errorf("a store failure was audited: %+v", e.audit.entries)
			}
			if _, err := e.resolver.Resolve(context.Background(), row.Request.RequestID, all); !errors.Is(err, app.ErrResolverUnavailable) {
				t.Errorf("Resolve = %v; want ErrResolverUnavailable", err)
			}
		})
	}
}

// TestResolverUnopenable: a stored value that cannot be opened (a key gone from the keyring, a
// corrupt row) is the call's error, not UNAVAILABLE, and is logged with the reference, never a
// value.
func TestResolverUnopenable(t *testing.T) {
	t.Parallel()
	for _, cause := range []error{app.ErrUnknownKey, app.ErrCiphertextInvalid, app.ErrPlaceInvalid} {
		t.Run(cause.Error(), func(t *testing.T) {
			t.Parallel()
			e := newResolverEnv(t)
			e.store.err, e.store.failOn = fmt.Errorf("read challenge secret: %w", cause), "secret"
			code := app.SecretRef(e.challenge)
			_, err := e.resolver.Hook(context.Background(), app.HookRequest{
				RequestID: e.row.Request.RequestID, Type: e.row.Request.Type, References: []string{code}, CallerID: "notifier",
			})
			var de *domain.Error
			if !errors.Is(err, cause) || errors.As(err, &de) {
				t.Errorf("Hook = %v; want %v, not a domain error", err, cause)
			}
			logs := e.logs.String()
			if !strings.Contains(logs, "level=ERROR") || !strings.Contains(logs, code) || strings.Contains(logs, "123456") {
				t.Errorf("logs %q; want an error naming %s, without values", logs, code)
			}
		})
	}
}

// TestResolverTypesRedacted: an open secret and a resolution never show a value: not under fmt,
// slog's text or JSON handler, or json.Marshal.
func TestResolverTypesRedacted(t *testing.T) {
	t.Parallel()
	secret := app.OpenSecret{Value: "sekrit-123456", Purpose: flow.PurposeVerifyIdentifier, ClientID: "web"}
	res := app.Resolution{
		Values:   map[string]string{"auth1:secret:x": "sekrit-123456", "auth1:identifier:y": "sekrit@example.org"},
		Resolved: 2, Result: app.ResolveOK,
	}
	for name, v := range map[string]any{"secret": secret, "resolution": res, "pointer": &res} {
		var text, js bytes.Buffer
		slog.New(slog.NewTextHandler(&text, nil)).Info("x", "v", v)
		slog.New(slog.NewJSONHandler(&js, nil)).Info("x", "v", v)
		nested, err := json.Marshal(struct{ V any }{v})
		if err != nil {
			t.Fatalf("%s: json.Marshal: %v", name, err)
		}
		for _, out := range []string{fmt.Sprint(v), fmt.Sprintf("%v", v), fmt.Sprintf("%#v", v), fmt.Sprintf("%+v", v), fmt.Sprintf("%s", v), text.String(), js.String(), string(nested)} {
			if strings.Contains(out, "sekrit") {
				t.Errorf("%s: %q holds a value", name, out)
			}
		}
	}
	if got := fmt.Sprint(res); !strings.Contains(got, "ok") || !strings.Contains(got, "2") {
		t.Errorf("resolution prints %q; want its result and counts", got)
	}
}

// TestResolverInProcess: Resolve applies the rules to the named row, without a type check or an
// audit entry.
func TestResolverInProcess(t *testing.T) {
	t.Parallel()
	e := newResolverEnv(t)
	code := app.SecretRef(e.challenge)
	got, err := e.resolver.Resolve(context.Background(), e.row.Request.RequestID, []string{code, app.SecretRef(e.ids.New())})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[code] != "123456" {
		t.Errorf("values = %v", got)
	}
	if len(e.audit.entries) != 0 {
		t.Errorf("in-process resolution audited: %+v", e.audit.entries)
	}
}

// TestNewResolverRefuses: a missing dependency or a window not above 0.
func TestNewResolverRefuses(t *testing.T) {
	t.Parallel()
	ok := app.ResolverOptions{Store: newFakeReferences(), Audit: &recordingAudit{}, RetiredWindow: week, Logger: slog.Default()}
	for name, edit := range map[string]func(*app.ResolverOptions){
		"no store":  func(o *app.ResolverOptions) { o.Store = nil },
		"no audit":  func(o *app.ResolverOptions) { o.Audit = nil },
		"no logger": func(o *app.ResolverOptions) { o.Logger = nil },
		"no window": func(o *app.ResolverOptions) { o.RetiredWindow = 0 },
	} {
		o := ok
		edit(&o)
		if r, err := app.NewResolver(o); err == nil || r != nil {
			t.Errorf("%s: NewResolver = %v, %v; want an error", name, r, err)
		}
	}
	if _, err := app.NewResolver(ok); err != nil {
		t.Errorf("NewResolver = %v", err)
	}
}

package app_test

import (
	"context"
	"log/slog"
	"maps"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
)

// resolverPG is the resolver on the registration environment's database.
type resolverPG struct {
	*resumeEnv
	resolver *app.Resolver
}

func newResolverPG(t *testing.T) *resolverPG {
	t.Helper()
	e := newResumeEnv(t)
	r, err := app.NewResolver(app.ResolverOptions{
		Store: postgres.NewDeliveryReferences(e.db, e.fc, slog.New(slog.DiscardHandler)), Audit: postgres.NewAudit(e.db),
		Links: map[string]string{"web": "https://app.example.com/account"}, RetiredWindow: 7 * 24 * time.Hour,
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &resolverPG{resumeEnv: e, resolver: r}
}

// sent registers email and returns the verification message's row and its challenge id.
func (e *resolverPG) sent(t *testing.T, email string) (app.RegistrationStarted, delivery, uuid.UUID) {
	t.Helper()
	before := len(e.deliveries(t, "auth.email_verification_code"))
	s := e.register(t, email)
	ds := e.deliveries(t, "auth.email_verification_code")
	if len(ds) != before+1 {
		t.Fatalf("deliveries = %d; want %d", len(ds), before+1)
	}
	d := ds[len(ds)-1]
	code, _ := d.Variables["code"].(string)
	id, err := uuid.Parse(code[len("auth1:secret:"):])
	if err != nil {
		t.Fatalf("code reference %q: %v", code, err)
	}
	return s, d, id
}

func (e *resolverPG) hook(t *testing.T, d delivery, refs ...string) app.Resolution {
	t.Helper()
	got, err := e.resolver.Hook(t.Context(), app.HookRequest{
		RequestID: d.RequestID, Type: d.Type, References: refs, CallerID: "notifier",
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// TestResolverPGChallengeClosed (T-12): a challenge's code resolves while it is open, and not once
// it is consumed, expired or exhausted; the identifier, still current, resolves throughout.
func TestResolverPGChallengeClosed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		close func(t *testing.T, e *resolverPG, s app.RegistrationStarted, code flow.Secret)
	}{
		{"consumed", func(t *testing.T, e *resolverPG, s app.RegistrationStarted, code flow.Secret) {
			if _, err := e.reg.VerifyCode(t.Context(), app.VerifyRegistrationCode{
				FlowID: s.FlowID, Handle: s.Handle, IdentifierType: "email", Code: code, IP: resumeIP,
			}); err != nil {
				t.Fatal(err)
			}
		}},
		{"expired", func(t *testing.T, e *resolverPG, _ app.RegistrationStarted, _ flow.Secret) {
			e.exec(t, "UPDATE challenges SET expires_at = now() - interval '1 second'")
		}},
		{"exhausted", func(t *testing.T, e *resolverPG, s app.RegistrationStarted, code flow.Secret) {
			wrong := flow.Secret("000000")
			if string(code) == string(wrong) {
				wrong = flow.Secret("111111")
			}
			for range challengeRules.MaxAttempts {
				_, _ = e.reg.VerifyCode(t.Context(), app.VerifyRegistrationCode{
					FlowID: s.FlowID, Handle: s.Handle, IdentifierType: "email", Code: wrong, IP: resumeIP,
				})
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newResolverPG(t)
			s, d, challenge := e.sent(t, "ada@example.org")
			code := e.code(t, challenge)
			ref := app.SecretRef(challenge)
			got := e.hook(t, d, d.Recipient, ref)
			if got.Values[ref] != string(code) || got.Values[d.Recipient] != "ada@example.org" || got.Result != app.ResolveOK {
				t.Fatalf("open: %+v", got.Result)
			}
			tc.close(t, e, s, code)
			got = e.hook(t, d, d.Recipient, ref)
			if _, ok := got.Values[ref]; ok {
				t.Errorf("%s: the code still resolves", tc.name)
			}
			if got.Values[d.Recipient] != "ada@example.org" || got.Result != app.ResolvePartial {
				t.Errorf("%s: recipient %v, result %s; want the current identifier, partial", tc.name,
					got.Values[d.Recipient] != "", got.Result)
			}
		})
	}
}

// TestResolverPGReadsOnly (T-23, I-15): resolving twice gives the same values and changes no row
// of the challenges, sends, flows, outbox, accounts or identifiers.
func TestResolverPGReadsOnly(t *testing.T) {
	t.Parallel()
	e := newResolverPG(t)
	_, d, challenge := e.sent(t, "ada@example.org")
	snapshot := func() map[string]string {
		out := map[string]string{}
		for _, table := range []string{"challenges", "challenge_sends", "flows", "outbox", "accounts", "identifiers"} {
			var s string
			if err := e.su.QueryRowContext(t.Context(),
				"SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text)::text, '') FROM "+table+" t").Scan(&s); err != nil {
				t.Fatal(err)
			}
			out[table] = s
		}
		return out
	}
	before := snapshot()
	refs := []string{d.Recipient, app.SecretRef(challenge)}
	first, second := e.hook(t, d, refs...), e.hook(t, d, refs...)
	if len(first.Values) != 2 || !maps.Equal(first.Values, second.Values) {
		t.Errorf("first %d values, second equal %v; want 2, equal", len(first.Values), maps.Equal(first.Values, second.Values))
	}
	after := snapshot()
	for table, s := range before {
		if after[table] != s {
			t.Errorf("%s changed by resolving", table)
		}
	}
	if got := e.audits(t, app.AuditDeliveryResolve); len(got) != 2 || got[0].Details["resolved"] != float64(2) {
		t.Errorf("audit rows = %+v; want 2, resolved 2", got)
	}
}

// TestResolverPGForeignReference (I-20): an open challenge of the same account, sent under
// another request, does not resolve through this one.
func TestResolverPGForeignReference(t *testing.T) {
	t.Parallel()
	e := newResolverPG(t)
	_, d, _ := e.sent(t, "resume@example.org")
	if err := e.reg.RequestResume(t.Context(), resumeCmd()); err != nil {
		t.Fatal(err)
	}
	resumes := e.resumes(t)
	if len(resumes) != 1 || !resumes[0].Open {
		t.Fatalf("resume challenges = %+v; want one open", resumes)
	}
	foreign := []string{app.SecretRef(resumes[0].ID), app.LinkRef(resumes[0].ID)}
	if got := e.hook(t, d, foreign...); len(got.Values) != 0 || got.Result != app.ResolveDenied {
		t.Errorf("foreign references resolved: %d values, %s", len(got.Values), got.Result)
	}
	rd := e.deliveries(t, resumeMessage)
	if len(rd) != 1 {
		t.Fatalf("resume deliveries = %d", len(rd))
	}
	if got := e.hook(t, rd[0], app.SecretRef(resumes[0].ID)); len(got.Values) != 1 {
		t.Errorf("the resume message's own code: %d values; want 1", len(got.Values))
	}
}

// TestResolverPGRetiredRecipient (rule 3): a notice to an identifier retired an hour ago resolves;
// the same identifier as a challenge message's recipient does not.
func TestResolverPGRetiredRecipient(t *testing.T) {
	t.Parallel()
	e := newResolverPG(t)
	_, d, _ := e.sent(t, "ada@example.org")
	outbox := postgres.NewOutbox(e.db, system.UUIDv7{})
	notice := app.DeliveryRequest{
		Type: "auth.notice_password_changed", Channel: "email", Locale: "en-GB", Recipient: d.Recipient,
		Variables: map[string]any{"how": "reset", "occurred_at": "2026-12-03T10:00:00Z"},
	}
	if err := e.deps.UnitOfWork.Do(t.Context(), func(ctx context.Context) error {
		if _, err := e.deps.Accounts.GetForUpdate(ctx, d.Subject); err != nil {
			return err
		}
		return outbox.Delivery(ctx, d.Subject, notice)
	}); err != nil {
		t.Fatal(err)
	}
	e.exec(t, "UPDATE identifiers SET retired_at = now() - interval '1 hour'")
	n := e.deliveries(t, notice.Type)
	if len(n) != 1 {
		t.Fatalf("notices = %d", len(n))
	}
	if got := e.hook(t, n[0], d.Recipient); got.Values[d.Recipient] != "ada@example.org" {
		t.Errorf("the notice's retired recipient did not resolve")
	}
	if got := e.hook(t, d, d.Recipient); len(got.Values) != 0 {
		t.Errorf("the challenge message's retired recipient resolved")
	}
}

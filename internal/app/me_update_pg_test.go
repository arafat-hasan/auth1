package app_test

// PATCH /v1/me on PostgreSQL (TDD-04 §2, TDD-06 §4): the profile change, account.profile_updated
// with exactly the fields that changed, the audit, and nothing written for a refusal or a change
// that changes nothing.

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/arafat-hasan/auth1/internal/adapters/amqp"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/testing/eventtest"
)

func strPtr(s string) *string { return &s }

// profileEvents returns the account's account.profile_updated data, each checked against the
// contract.
func (e *meEnv) profileEvents(t *testing.T) []event {
	t.Helper()
	v := eventtest.New(t)
	evs := e.events(t, e.user.ID, app.EventProfileUpdated)
	for _, ev := range evs {
		data, err := json.Marshal(ev.Data)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := amqp.Envelope(app.EventRow{ID: e.user.ID, Type: app.EventProfileUpdated, AccountID: e.user.ID,
			AccountVersion: ev.Version, Time: time.Now(), Data: data}, "/auth1", 1)
		if err != nil {
			t.Fatal(err)
		}
		v.Check(t, msg.Body)
	}
	return evs
}

func TestMeUpdate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		cmd         app.UpdateProfile
		wantChanged []string // nil: no event, no audit, no version move
		wantName    string
		wantLocale  string
	}{
		{"both", app.UpdateProfile{DisplayName: strPtr("Grace"), Locale: strPtr("fr")}, []string{"display_name", "locale"}, "Grace", "fr"},
		{"name", app.UpdateProfile{DisplayName: strPtr("Grace")}, []string{"display_name"}, "Grace", "en-GB"},
		{"locale", app.UpdateProfile{Locale: strPtr("en")}, []string{"locale"}, "Ada", "en"},
		{"locale changed, name the same", app.UpdateProfile{DisplayName: strPtr("Ada"), Locale: strPtr("fr")}, []string{"locale"}, "Ada", "fr"},
		{"the same values", app.UpdateProfile{DisplayName: strPtr("Ada"), Locale: strPtr("en-GB")}, nil, "Ada", "en-GB"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newMeEnv(t)
			cur := e.current(t, "web")
			before := e.version(t, e.user.ID)
			got, err := e.me.Update(t.Context(), cur, tt.cmd)
			if err != nil {
				t.Fatal(err)
			}
			if got.DisplayName != tt.wantName || got.Locale != tt.wantLocale || got.AccountID != e.user.ID {
				t.Errorf("profile %q, %q; want %q, %q", got.DisplayName, got.Locale, tt.wantName, tt.wantLocale)
			}
			evs := e.profileEvents(t)
			audits := e.audits(t, "profile.update")
			if tt.wantChanged == nil {
				if len(evs) != 0 || len(audits) != 0 || e.version(t, e.user.ID) != before {
					t.Errorf("no change: %d events, %d audits, version %d → %d; want none and no move", len(evs), len(audits), before, e.version(t, e.user.ID))
				}
				return
			}
			if len(evs) != 1 {
				t.Fatalf("%d events, want 1", len(evs))
			}
			want := map[string]any{"account_id": e.user.ID.String(), "changed": toAny(tt.wantChanged),
				"actor": map[string]any{"kind": "account", "id": e.user.ID.String()}}
			if diff := cmp.Diff(want, evs[0].Data); diff != "" {
				t.Errorf("event data (-want +got):\n%s", diff)
			}
			if after := e.version(t, e.user.ID); after != before+1 || evs[0].Version != before+1 {
				t.Errorf("version %d → %d, event at %d; want one step", before, after, evs[0].Version)
			}
			if len(audits) != 1 || audits[0]["outcome"] != "success" {
				t.Fatalf("audits %v, want one success", audits)
			}
			if diff := cmp.Diff(map[string]any{"changed": toAny(tt.wantChanged), "outcome": "success"}, audits[0]); diff != "" {
				t.Errorf("audit details (-want +got):\n%s", diff)
			}
			if strings.Contains(e.logs.String(), "Grace") {
				t.Errorf("the display name is in the log:\n%s", e.logs.String())
			}
		})
	}
}

// TestMeUpdateRefused: an unknown locale or a foreign Origin is refused before anything is
// written.
func TestMeUpdateRefused(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		cmd   app.UpdateProfile
		code  domain.Code
		field string
	}{
		{"unknown locale", app.UpdateProfile{DisplayName: strPtr("Grace"), Locale: strPtr("de")}, domain.CodeValidationFailed, "locale"},
		{"foreign origin", app.UpdateProfile{DisplayName: strPtr("Grace"), Meta: app.RequestMeta{Origin: "https://evil.example"}}, domain.CodeOriginNotAllowed, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newMeEnv(t)
			cur := e.current(t, "web")
			before := e.version(t, e.user.ID)
			_, err := e.me.Update(t.Context(), cur, tt.cmd)
			if codeOf(err) != tt.code {
				t.Fatalf("Update = %v, want %s", err, tt.code)
			}
			if tt.field != "" {
				var de *domain.Error
				if !errors.As(err, &de) || len(de.Fields) != 1 || de.Fields[0].Field != tt.field {
					t.Errorf("fields %v, want %s", de, tt.field)
				}
			}
			p, err := e.me.Get(t.Context(), cur)
			if err != nil {
				t.Fatal(err)
			}
			if p.DisplayName != "Ada" || len(e.profileEvents(t)) != 0 || e.version(t, e.user.ID) != before {
				t.Errorf("a refusal wrote: name %q, version %d → %d", p.DisplayName, before, e.version(t, e.user.ID))
			}
		})
	}
}

// TestUpdateProfilePrints: the command prints without the display name.
func TestUpdateProfilePrints(t *testing.T) {
	t.Parallel()
	if s := printed(app.UpdateProfile{DisplayName: strPtr("Grace Hopper")}); strings.Contains(s, "Grace") {
		t.Errorf("printed %q", s)
	}
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// TestMeUpdateStatusRaced: an account deleted, suspended or banned after the middleware read its
// status is refused under the lock (TOKEN_INVALID, ACCOUNT_RESTRICTED) and nothing is written: no
// change, no event, no audit, no version move.
func TestMeUpdateStatusRaced(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		status string
		code   domain.Code
	}{
		{"deleted", domain.CodeTokenInvalid},
		{"suspended", domain.CodeAccountRestricted},
		{"banned", domain.CodeAccountRestricted},
	} {
		t.Run(tt.status, func(t *testing.T) {
			t.Parallel()
			e := newMeEnv(t)
			cur := e.current(t, "web")
			e.exec(t, "UPDATE accounts SET status = ?, status_reason = CASE WHEN ? = 'deleted' THEN NULL ELSE 'abuse' END WHERE id = ?",
				tt.status, tt.status, e.user.ID)
			before := e.version(t, e.user.ID)
			if _, err := e.me.Update(t.Context(), cur, app.UpdateProfile{DisplayName: strPtr("Grace")}); codeOf(err) != tt.code {
				t.Fatalf("Update = %v, want %s", err, tt.code)
			}
			if evs, audits := e.profileEvents(t), e.audits(t, "profile.update"); len(evs) != 0 || len(audits) != 0 || e.version(t, e.user.ID) != before {
				t.Errorf("a refusal wrote: %d events, %d audits, version %d → %d", len(evs), len(audits), before, e.version(t, e.user.ID))
			}
			if tt.status != "deleted" {
				if p, err := e.me.Get(t.Context(), cur); err != nil || p.DisplayName != "Ada" {
					t.Errorf("display name %q (%v), want Ada unchanged", p.DisplayName, err)
				}
			}
		})
	}
}

// TestMeUpdateAnswersFromTransaction: Update answers the profile Get gives afterwards, built in its
// own transaction, for a change and for one that changes nothing.
func TestMeUpdateAnswersFromTransaction(t *testing.T) {
	t.Parallel()
	e := newMeEnv(t)
	cur := e.current(t, "web")
	e.grant(t, e.user.ID, "auditor")
	for _, cmd := range []app.UpdateProfile{{DisplayName: strPtr("Grace"), Locale: strPtr("fr")}, {Locale: strPtr("fr")}} {
		got, err := e.me.Update(t.Context(), cur, cmd)
		if err != nil {
			t.Fatal(err)
		}
		want, err := e.me.Get(t.Context(), cur)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("Update answer (-Get +Update):\n%s", diff)
		}
	}
}

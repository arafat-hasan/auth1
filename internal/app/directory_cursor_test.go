package app_test

import (
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain"
	"github.com/arafat-hasan/auth1/internal/domain/account"
)

var cursorLast = uuid.MustParse("01900000-0000-7000-8000-000000000042")

func cursorTime(s string) *time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		panic(err)
	}
	return &t
}

func baseFilter() app.ListFilter {
	return app.ListFilter{
		Statuses:    []account.Status{account.StatusActive, account.StatusSuspended},
		Roles:       []string{"admin", "user"},
		CreatedFrom: cursorTime("2026-01-01T00:00:00Z"),
		CreatedTo:   cursorTime("2026-06-01T00:00:00Z"),
	}
}

// wantCursorRefused fails unless err is VALIDATION_FAILED naming the field cursor.
func wantCursorRefused(t *testing.T, err error) {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != domain.CodeValidationFailed {
		t.Fatalf("err = %v, want VALIDATION_FAILED", err)
	}
	if len(de.Fields) != 1 || de.Fields[0].Field != "cursor" {
		t.Fatalf("fields = %+v, want cursor", de.Fields)
	}
}

func TestCursorRoundTrip(t *testing.T) {
	t.Parallel()
	f := baseFilter()
	c := app.EncodeCursor(cursorLast, f)
	got, err := app.DecodeCursor(c, f)
	if err != nil {
		t.Fatal(err)
	}
	if got != cursorLast {
		t.Fatalf("last = %s, want %s", got, cursorLast)
	}
}

func TestCursorBoundToFilters(t *testing.T) {
	t.Parallel()
	c := app.EncodeCursor(cursorLast, baseFilter())
	refused := map[string]func(*app.ListFilter){
		"statuses":        func(f *app.ListFilter) { f.Statuses = []account.Status{account.StatusActive} },
		"no statuses":     func(f *app.ListFilter) { f.Statuses = nil },
		"roles":           func(f *app.ListFilter) { f.Roles = []string{"admin"} },
		"created_from":    func(f *app.ListFilter) { f.CreatedFrom = cursorTime("2026-01-01T00:00:01Z") },
		"no created_from": func(f *app.ListFilter) { f.CreatedFrom = nil },
		"created_to":      func(f *app.ListFilter) { f.CreatedTo = cursorTime("2026-06-02T00:00:00Z") },
		"include_deleted": func(f *app.ListFilter) { f.IncludeDeleted = true },
		"role as status":  func(f *app.ListFilter) { f.Statuses, f.Roles = nil, []string{"active", "suspended", "admin", "user"} },
	}
	for name, change := range refused {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := baseFilter()
			change(&f)
			_, err := app.DecodeCursor(c, f)
			wantCursorRefused(t, err)
		})
	}
	accepted := map[string]func(*app.ListFilter){
		"statuses reordered": func(f *app.ListFilter) {
			f.Statuses = []account.Status{account.StatusSuspended, account.StatusActive, account.StatusActive}
		},
		"roles reordered":   func(f *app.ListFilter) { f.Roles = []string{"user", "admin", "user"} },
		"other time zone":   func(f *app.ListFilter) { f.CreatedFrom = cursorTime("2026-01-01T06:00:00+06:00") },
		"same, new pointer": func(f *app.ListFilter) { f.CreatedTo = cursorTime("2026-06-01T00:00:00.000Z") },
	}
	for name, change := range accepted {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := baseFilter()
			change(&f)
			if _, err := app.DecodeCursor(c, f); err != nil {
				t.Fatalf("refused: %v", err)
			}
		})
	}
}

func TestCursorMalformed(t *testing.T) {
	t.Parallel()
	f := baseFilter()
	good := app.EncodeCursor(cursorLast, f)
	raw, err := base64.RawURLEncoding.DecodeString(good)
	if err != nil {
		t.Fatalf("cursor is not unpadded base64url: %v", err)
	}
	enc := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	hash := f.Hash()
	h := base64.RawURLEncoding.EncodeToString(hash[:])
	cases := map[string]string{
		"empty":           "",
		"not base64url":   "!!!",
		"padded":          base64.URLEncoding.EncodeToString(raw) + "==",
		"std alphabet":    base64.StdEncoding.EncodeToString(append(raw, 0xfb, 0xff)),
		"not json":        enc("not json"),
		"json array":      enc(`[]`),
		"unknown field":   enc(`{"last_id":"` + cursorLast.String() + `","filter_hash":"` + h + `","x":1}`),
		"no last_id":      enc(`{"filter_hash":"` + h + `"}`),
		"no filter_hash":  enc(`{"last_id":"` + cursorLast.String() + `"}`),
		"bad uuid":        enc(`{"last_id":"nope","filter_hash":"` + h + `"}`),
		"nil uuid":        enc(`{"last_id":"` + uuid.Nil.String() + `","filter_hash":"` + h + `"}`),
		"short hash":      enc(`{"last_id":"` + cursorLast.String() + `","filter_hash":"` + h[:20] + `"}`),
		"trailing data":   enc(`{"last_id":"` + cursorLast.String() + `","filter_hash":"` + h + `"} {}`),
		"hash not base64": enc(`{"last_id":"` + cursorLast.String() + `","filter_hash":"***"}`),
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := app.DecodeCursor(c, f)
			wantCursorRefused(t, err)
		})
	}
}

func FuzzDecodeCursor(f *testing.F) {
	filter := baseFilter()
	f.Add(app.EncodeCursor(cursorLast, filter))
	f.Add("")
	f.Add("e30")
	f.Fuzz(func(t *testing.T, s string) {
		last, err := app.DecodeCursor(s, filter)
		if err != nil {
			wantCursorRefused(t, err)
			return
		}
		if got := app.EncodeCursor(last, filter); got != s {
			t.Fatalf("accepted %q, which encodes as %q", s, got)
		}
	})
}

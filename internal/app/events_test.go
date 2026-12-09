package app_test

import (
	"slices"
	"testing"

	"github.com/arafat-hasan/auth1/internal/app"
)

func TestEventDataVersion(t *testing.T) {
	t.Parallel()
	types := app.EventTypes()
	if len(types) != 14 {
		t.Fatalf("EventTypes() = %d types, want the 14 of TDD-06 §4", len(types))
	}
	if !slices.IsSorted(types) {
		t.Errorf("EventTypes() = %v, not sorted", types)
	}
	for _, typ := range types {
		v, ok := app.EventDataVersion(typ)
		if !ok || v != 1 {
			t.Errorf("EventDataVersion(%q) = %d, %v; want 1, true", typ, v, ok)
		}
	}
	for _, typ := range []string{app.EventIdentifierVerified, app.EventRegistrationExpired, app.EventRegistered, app.EventDeleted} {
		if !slices.Contains(types, typ) {
			t.Errorf("EventTypes() lacks %q", typ)
		}
	}
	for _, typ := range []string{"", "account.unknown", "Account.Registered"} {
		if v, ok := app.EventDataVersion(typ); ok {
			t.Errorf("EventDataVersion(%q) = %d, true; want false", typ, v)
		}
	}
	// The list is a copy.
	types[0] = "changed"
	if app.EventTypes()[0] == "changed" {
		t.Error("EventTypes() shares its slice")
	}
}

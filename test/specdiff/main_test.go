package main

import (
	"slices"
	"strings"
	"testing"
)

// TestVersions checks that both contracts have a semantic version, without a pre-release part.
func TestVersions(t *testing.T) {
	t.Parallel()
	for _, name := range contractFiles {
		if _, err := infoVersion([]byte(contract(t, name))); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestCheckVersion: a contract that differs from the released one has a higher version than it.
func TestCheckVersion(t *testing.T) {
	t.Parallel()
	doc := func(version, text string) string {
		return "info:\n  title: auth1\n  version: " + version + "\n  description: " + text + "\n"
	}
	tests := []struct {
		name, released, current string
		ok                      bool
	}{
		{"the same", doc("1.0.0", "a"), doc("1.0.0", "a"), true},
		{"changed, same version", doc("1.0.0", "a"), doc("1.0.0", "b"), false},
		{"changed, patch", doc("1.0.0", "a"), doc("1.0.1", "b"), true},
		{"changed, by number", doc("1.9.0", "a"), doc("1.10.0", "b"), true},
		{"changed, lower", doc("1.10.0", "a"), doc("1.9.9", "b"), false},
		{"pre-release", doc("1.0.0", "a"), doc("1.1.0-rc.1", "b"), false},
		{"two parts", doc("1.0.0", "a"), doc("'1.1'", "b"), false},
		{"none", doc("1.0.0", "a"), "info: {}\n", false},
		{"none released", "info: {}\n", doc("1.0.0", "a"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checkVersion([]byte(tt.released), []byte(tt.current))
			if (err == nil) != tt.ok {
				t.Errorf("checkVersion = %v, want ok %v", err, tt.ok)
			}
		})
	}
}

// TestBreakingEvents checks which changes of api/asyncapi.yaml are found breaking (SDD D-15).
func TestBreakingEvents(t *testing.T) {
	t.Parallel()
	const via = "                via:\n                  type: string\n                  enum:\n"
	tests := []struct {
		name string
		edit func(t *testing.T, s string) string
		want string // in a change found; empty for none
	}{
		{"nothing", func(_ *testing.T, s string) string { return s }, ""},
		{"a description", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "description: Where enrolment happened", "description: Where it was enrolled")
		}, ""},
		{"a new optional field", func(t *testing.T, s string) string {
			return replaceOnce(t, s, via, "                device:\n                  type: string\n"+via)
		}, ""},
		{"a new event type", func(_ *testing.T, s string) string {
			// The old file is the one without it.
			return s
		}, ""},
		{"an event type gone", func(t *testing.T, s string) string {
			return cut(t, s, "  account_profile_updated:\n", "  account_password_changed:\n")
		}, "account.profile_updated v1: gone"},
		{"another routing key", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "address: account.deleted", "address: account.closed")
		}, "account.deleted v1: gone"},
		{"a field gone", func(t *testing.T, s string) string {
			return cut(t, s, "                previous_identifier_id:\n", "                actor:\n")
		}, "data.previous_identifier_id: gone"},
		{"a field no longer required", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "              - via\n", "")
		}, "data.via: no longer required"},
		{"a field of every event no longer required", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "      - accountversion\n", "")
		}, "accountversion: no longer required"},
		{"an enum value gone", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "                  - sign_in\n", "")
		}, `data.via: enum no longer has "sign_in"`},
		{"an enum value more", func(t *testing.T, s string) string {
			return replaceOnce(t, s, via, via+"                  - invitation\n")
		}, `data.via: enum has the new value "invitation"`},
		{"no enum any more", func(t *testing.T, s string) string {
			return cut(t, s, "                  enum:\n                  - self_service\n", "                  description: Where enrolment happened\n")
		}, "data.via: no enum any more"},
		{"another type", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "                count:\n                  type: integer", "                count:\n                  type: string")
		}, "data.count: type was integer, is string"},
		{"another type of the items", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "                removed:\n                  type: array\n                  items:\n                    $ref: '#/components/schemas/Role'",
				"                removed:\n                  type: array\n                  items:\n                    type: integer")
		}, "data.removed[]: type was string, is integer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			released := contract(t, "asyncapi.yaml")
			current := tt.edit(t, released)
			if tt.name == "a new event type" {
				released = cut(t, released, "  account_profile_updated:\n", "  account_password_changed:\n")
			}
			got, err := breakingEvents([]byte(released), []byte(current))
			if err != nil {
				t.Fatal(err)
			}
			if tt.want == "" {
				if len(got) > 0 {
					t.Errorf("found %q, want none", got)
				}
				return
			}
			if !slices.ContainsFunc(got, func(g string) bool { return strings.Contains(g, tt.want) }) {
				t.Errorf("found %q, want %q", got, tt.want)
			}
		})
	}
}

// TestEventVersionReplaced: a version of an event may go once a release had a later one beside it, so that
// consumers had time to move (SDD D-15).
func TestEventVersionReplaced(t *testing.T) {
	t.Parallel()
	doc := func(versions ...string) []byte {
		s := "channels:\n  a:\n    address: account.a\n    messages:\n"
		for _, v := range versions {
			s += "      a_v" + v + ": {$ref: '#/components/messages/a_v" + v + "'}\n"
		}
		s += "components:\n  messages:\n"
		for _, v := range versions {
			s += "    a_v" + v + ":\n      name: account.a\n      payload: {type: object, properties: {dataversion: {const: " + v + "}}}\n"
		}
		return []byte(s)
	}
	tests := []struct {
		name              string
		released, current []byte
		breaking          int
	}{
		{"both published", doc("1"), doc("1", "2"), 0},
		{"replaced", doc("1"), doc("2"), 1},
		{"the old one dropped after both", doc("1", "2"), doc("2"), 0},
		{"the new one dropped", doc("1", "2"), doc("1"), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := breakingEvents(tt.released, tt.current)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != tt.breaking {
				t.Errorf("found %q, want %d", got, tt.breaking)
			}
		})
	}
}

// TestBreakingEventsReadsNothing: a file without events is an error, not a contract with nothing to break.
func TestBreakingEventsReadsNothing(t *testing.T) {
	t.Parallel()
	good := contract(t, "asyncapi.yaml")
	for name, tt := range map[string][2]string{
		"released": {"info: {}\n", good}, "current": {good, "info: {}\n"}, "not YAML": {"a: [", good},
		"a reference to nothing": {good, replaceOnce(t, good, "$ref: '#/components/schemas/Role'", "$ref: '#/components/schemas/Gone'")},
	} {
		if got, err := breakingEvents([]byte(tt[0]), []byte(tt[1])); err == nil {
			t.Errorf("%s: found %q and no error", name, got)
		}
	}
}

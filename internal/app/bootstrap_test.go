package app_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
)

// TestParseBootstrapEmails: one address per line, normalised, each once and in file order; a bad
// line is named by its number and never quoted (P-3).
func TestParseBootstrapEmails(t *testing.T) {
	t.Parallel()
	withEmail, err := identifier.NewRegistry(identifier.Builtin(), map[string]identifier.Policy{"email": emailPol})
	if err != nil {
		t.Fatal(err)
	}
	noEmail, err := identifier.NewRegistry(identifier.Builtin(), map[string]identifier.Policy{"phone": phonePol})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		file string
		reg  *identifier.Registry
		want []string
		err  string
	}{
		"empty":                     {"", withEmail, nil, ""},
		"comments and blanks":       {"# admins\n\n  \t\n  # more\n", withEmail, nil, ""},
		"order, spaces, repeats":    {"B@Example.org\r\n a@example.org \nb@example.org\n#c@example.org\n", withEmail, []string{"b@example.org", "a@example.org"}, ""},
		"no newline at the end":     {"a@example.org", withEmail, []string{"a@example.org"}, ""},
		"byte-order mark":           {"\ufeff# admins\na@example.org\n", withEmail, []string{"a@example.org"}, ""},
		"not an address":            {"a@example.org\n\nsecret-person\n", withEmail, nil, "line 3"},
		"two on one line":           {"secret@example.org, b@example.org\n", withEmail, nil, "line 1"},
		"a line too long":           {"a@example.org\n" + strings.Repeat("secret", 20000), withEmail, nil, "line 2"},
		"no email type":             {"#x\nsecret@example.org\n", noEmail, nil, "line 2"},
		"no email type, no address": {"# none\n", noEmail, nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := app.ParseBootstrapEmails(strings.NewReader(tc.file), tc.reg)
			var values []string
			for _, e := range got {
				values = append(values, e.Value)
			}
			if tc.err == "" && (err != nil || !slices.Equal(values, tc.want)) {
				t.Errorf("got %v, %v; diff %s", got, err, cmp.Diff(tc.want, values))
			}
			if tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err) || strings.Contains(err.Error(), "secret")) {
				t.Errorf("err = %v; want it to name %s and no value", err, tc.err)
			}
		})
	}
}

// TestBootstrapEmailLines: an address keeps its line in the file, past comments, blanks and repeats,
// and prints as it alone.
func TestBootstrapEmailLines(t *testing.T) {
	t.Parallel()
	reg, err := identifier.NewRegistry(identifier.Builtin(), map[string]identifier.Policy{"email": emailPol})
	if err != nil {
		t.Fatal(err)
	}
	got, err := app.ParseBootstrapEmails(strings.NewReader("# admins\n\na@example.org\nA@example.org\nb@example.org\n"), reg)
	if err != nil || len(got) != 2 || got[0].Line != 3 || got[1].Line != 5 {
		t.Fatalf("got %v, %v; want lines 3 and 5", got, err)
	}
	if s := fmt.Sprintf("%v %+v %#v %s", got, app.BootstrapOptions{Emails: got}, got[0], got[1].LogValue()); strings.Contains(s, "example") {
		t.Errorf("%q holds an address", s)
	}
}

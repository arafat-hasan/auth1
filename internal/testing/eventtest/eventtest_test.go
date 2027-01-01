package eventtest

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// recorder is a TB that records failures instead of ending the test.
type recorder struct {
	failed bool
	msgs   []string
}

func (r *recorder) Helper() {}
func (r *recorder) Errorf(format string, args ...any) {
	r.failed = true
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}
func (r *recorder) Fatalf(format string, args ...any) { r.Errorf(format, args...) }

func TestMessagesListed(t *testing.T) {
	t.Parallel()
	v := New(t)
	msgs := v.Messages()
	if len(msgs) < 14 {
		t.Fatalf("Messages() = %d messages, want at least 14", len(msgs))
	}
	seen := map[string]bool{}
	for _, m := range msgs {
		if m.Name == "" || m.DataVersion < 1 {
			t.Errorf("message %+v has no name or version", m)
		}
		seen[m.Name] = true
	}
	if !seen["account.registered"] || !seen["account.deleted"] {
		t.Errorf("Messages() = %v, missing account.registered or account.deleted", msgs)
	}
}

func TestValidatorAcceptsExamples(t *testing.T) {
	t.Parallel()
	v := New(t)
	ex := v.Examples()
	if len(ex) < 14 {
		t.Fatalf("Examples() = %d, want one per message at least", len(ex))
	}
	for _, body := range ex {
		r := &recorder{}
		v.Check(r, body)
		if r.failed {
			t.Errorf("example %s refused: %v", body, r.msgs)
		}
	}
}

// example returns the account.identifier_verified example, decoded, for a test to change.
func example(t *testing.T, v *Validator) map[string]any {
	t.Helper()
	for _, body := range v.Examples() {
		var m map[string]any
		if err := json.Unmarshal(body, &m); err != nil {
			t.Fatal(err)
		}
		if m["type"] == "account.identifier_verified" {
			return m
		}
	}
	t.Fatal("no account.identifier_verified example")
	return nil
}

func TestValidatorRefuses(t *testing.T) {
	t.Parallel()
	v := New(t)
	tests := []struct {
		name   string
		change func(m map[string]any)
	}{
		{"missing accountversion", func(m map[string]any) { delete(m, "accountversion") }},
		{"dataversion 2", func(m map[string]any) { m["dataversion"] = 2 }},
		{"unknown type", func(m map[string]any) { m["type"] = "account.unknown" }},
		{"email in data", func(m map[string]any) { m["data"].(map[string]any)["email"] = "a@example.com" }},
		{"wrong specversion", func(m map[string]any) { m["specversion"] = "0.3" }},
		{"not JSON", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var body []byte
			if tc.change == nil {
				body = []byte("{")
			} else {
				m := example(t, v)
				tc.change(m)
				var err error
				if body, err = json.Marshal(m); err != nil {
					t.Fatal(err)
				}
			}
			r := &recorder{}
			v.Check(r, body)
			if !r.failed {
				t.Fatalf("Check accepted %s", body)
			}
			if strings.Contains(strings.Join(r.msgs, " "), "a@example.com") {
				t.Errorf("the failure repeats the value: %v", r.msgs)
			}
		})
	}
}

// TestContractLetsDataGrow: a consumer that validates with the contract as published accepts a field that a
// later version adds to data (SDD D-15), though the Validator, for auth1's own events, refuses one.
func TestContractLetsDataGrow(t *testing.T) {
	t.Parallel()
	v, err := loadContract(false)
	if err != nil {
		t.Fatal(err)
	}
	strict := New(t)
	for _, body := range v.Examples() {
		var m map[string]any
		if err := json.Unmarshal(body, &m); err != nil {
			t.Fatal(err)
		}
		m["data"].(map[string]any)["added_later"] = true
		grown, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := v.Validate(grown); err != nil {
			t.Errorf("%s: the contract refuses a new field: %v", m["type"], err)
		}
		if err := strict.Validate(grown); err == nil {
			t.Errorf("%s: the Validator accepts a field that the contract does not name", m["type"])
		}
	}
}

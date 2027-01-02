package problem

import (
	"bytes"
	"maps"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"go.yaml.in/yaml/v3"

	"github.com/arafat-hasan/auth1/internal/domain"
)

// openAPI is the part of api/openapi.yaml these tests read.
type openAPI struct {
	Paths      map[string]map[string]operation `yaml:"paths"`
	Components struct {
		Schemas struct {
			Problem struct {
				Required   []string `yaml:"required"`
				Properties map[string]struct {
					Enum   []string `yaml:"x-extensible-enum"`
					Closed []string `yaml:"enum"`
				} `yaml:"properties"`
			} `yaml:"Problem"`
		} `yaml:"schemas"`
		Responses map[string]any `yaml:"responses"`
	} `yaml:"components"`
}

type operation struct {
	OperationID string           `yaml:"operationId"`
	Security    []map[string]any `yaml:"security"`
	RequestBody *struct {
		Content map[string]any `yaml:"content"`
	} `yaml:"requestBody"`
	Responses map[string]struct {
		Ref string `yaml:"$ref"`
	} `yaml:"responses"`
}

func loadOpenAPI(t *testing.T) openAPI {
	t.Helper()
	raw, err := os.ReadFile("../../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc openAPI
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

// TestContractCodes checks that the Problem schema's code enum is the domain catalogue, and that it
// and the reasons of a refused password are the only open lists.
func TestContractCodes(t *testing.T) {
	t.Parallel()

	schema := loadOpenAPI(t).Components.Schemas.Problem
	if closed := schema.Properties["code"].Closed; closed != nil {
		t.Errorf("Problem.code has an enum, which refuses a code that a later version adds (SDD §10): %v", closed)
	}
	raw, err := os.ReadFile("../../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	// A new value of any other list is a breaking change (SDD §10).
	open := []string{"/components/schemas/Problem/properties/code", "/components/schemas/Problem/properties/reasons/items"}
	if diff := cmp.Diff(open, slices.Sorted(slices.Values(openLists("", doc)))); diff != "" {
		t.Errorf("lists that may grow (-want +got):\n%s", diff)
	}
	var codes []string
	for _, c := range domain.Codes() {
		codes = append(codes, string(c))
	}
	if diff := cmp.Diff(slices.Sorted(slices.Values(schema.Properties["code"].Enum)), slices.Sorted(slices.Values(codes))); diff != "" {
		t.Errorf("Problem.codes (-contract +domain):\n%s", diff)
	}
}

// openLists returns the path of every schema below v that has an x-extensible-enum.
func openLists(path string, v any) (found []string) {
	switch v := v.(type) {
	case map[string]any:
		for key, value := range v {
			if key == "x-extensible-enum" {
				found = append(found, path)
				continue
			}
			found = append(found, openLists(path+"/"+key, value)...)
		}
	case []any:
		for _, value := range v {
			found = append(found, openLists(path+"/[]", value)...)
		}
	}
	return found
}

// TestContractMembers renders a body with every optional member and checks its keys against the
// Problem schema.
func TestContractMembers(t *testing.T) {
	t.Parallel()

	schema := loadOpenAPI(t).Components.Schemas.Problem
	left := 1
	_, body := write(t, &bytes.Buffer{}, &domain.Error{
		Code: domain.CodeValidationFailed, Detail: "d", RetryAfter: time.Second, AttemptsLeft: &left,
		Reasons: []string{"too_short"}, Fields: []domain.FieldError{{Field: "f", Code: "c"}},
	})
	for k := range body {
		if _, ok := schema.Properties[k]; !ok {
			t.Errorf("member %q is not in the Problem schema", k)
		}
	}
	for _, k := range schema.Required {
		if _, ok := body[k]; !ok {
			t.Errorf("required member %q is missing", k)
		}
	}
	t.Logf("schema members: %v", slices.Sorted(maps.Keys(schema.Properties)))
}

// TestContractBodyLimit checks that every operation with a request body documents the 413.
func TestContractBodyLimit(t *testing.T) {
	t.Parallel()

	doc := loadOpenAPI(t)
	if _, ok := doc.Components.Responses["PayloadTooLarge"]; !ok {
		t.Fatal("components/responses/PayloadTooLarge is missing")
	}
	n := 0
	for path, ops := range doc.Paths {
		for method, op := range ops {
			if op.RequestBody == nil {
				continue
			}
			n++
			if _, ok := op.Responses["413"]; !ok {
				t.Errorf("%s %s takes a body but does not list 413", method, path)
			}
		}
	}
	if n == 0 {
		t.Error("found no operation with a request body")
	}
}

// TestContractOriginRefusal checks that every state-changing browser operation (an unsafe method,
// not a service operation, with no body or a JSON body) documents the 403 that answers
// ORIGIN_NOT_ALLOWED (TDD-04 §4.2), and that the cookie-bearing operations' 401 documents the
// cookie it clears (TDD-04 §4.1).
func TestContractOriginRefusal(t *testing.T) {
	t.Parallel()

	doc := loadOpenAPI(t)
	unsafe := map[string]bool{"post": true, "put": true, "patch": true, "delete": true}
	n := 0
	for path, ops := range doc.Paths {
		for method, op := range ops {
			if !unsafe[method] || isService(op) {
				continue
			}
			if op.RequestBody != nil {
				if _, ok := op.RequestBody.Content["application/json"]; !ok {
					continue
				}
			}
			n++
			if r, ok := op.Responses["403"]; !ok || r.Ref != "#/components/responses/Forbidden" {
				t.Errorf("%s %s: a browser operation must list 403 Forbidden (ORIGIN_NOT_ALLOWED)", method, path)
			}
		}
	}
	if n == 0 {
		t.Error("found no browser operation")
	}
	for _, id := range []string{"refreshSession", "signOut"} {
		op, ok := operationByID(doc, id)
		if !ok {
			t.Errorf("operation %s is missing", id)
			continue
		}
		if r := op.Responses["401"]; r.Ref != "#/components/responses/SessionInvalid" {
			t.Errorf("%s: 401 is %q, want the SessionInvalid response, which clears the cookie", id, r.Ref)
		}
	}
}

// TestContractUnavailable checks that every operation documents the 503 of an exhausted database
// pool (R-5, TDD-07 §7), but the server metadata, which reads nothing.
func TestContractUnavailable(t *testing.T) {
	t.Parallel()

	n := 0
	for path, ops := range loadOpenAPI(t).Paths {
		for method, op := range ops {
			if op.OperationID == "getServerMetadata" {
				continue
			}
			n++
			if r, ok := op.Responses["503"]; !ok || r.Ref != "#/components/responses/Unavailable" {
				t.Errorf("%s %s does not list 503 Unavailable", method, path)
			}
		}
	}
	if n == 0 {
		t.Error("found no operation")
	}
}

// isService reports whether op is a service operation: one whose security is workload or
// serviceToken.
func isService(op operation) bool {
	for _, req := range op.Security {
		if _, ok := req["workload"]; ok {
			return true
		}
		if _, ok := req["serviceToken"]; ok {
			return true
		}
	}
	return false
}

func operationByID(doc openAPI, id string) (operation, bool) {
	for _, ops := range doc.Paths {
		for _, op := range ops {
			if op.OperationID == id {
				return op, true
			}
		}
	}
	return operation{}, false
}

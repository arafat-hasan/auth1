package gen_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/pb33f/libopenapi"
	"github.com/pb33f/libopenapi/datamodel/high/base"

	"github.com/arafat-hasan/auth1/internal/http/gen"
)

const testUUID = "0192f1c4-8d3a-7b2e-9f10-2c4d5e6f7a8b"

// bodySchemas returns the schema of each operation's request body in api/openapi.yaml, by operation id.
func bodySchemas(t *testing.T) map[string]*base.Schema {
	t.Helper()
	raw, err := os.ReadFile("../../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := libopenapi.NewDocument(raw)
	if err != nil {
		t.Fatal(err)
	}
	model, err := doc.BuildV3Model()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*base.Schema{}
	for _, item := range model.Model.Paths.PathItems.FromOldest() {
		for _, o := range item.GetOperations().FromOldest() {
			if o.RequestBody == nil {
				continue
			}
			for _, media := range o.RequestBody.Content.FromOldest() {
				out[o.OperationId] = media.Schema.Schema()
			}
		}
	}
	return out
}

// sample returns a value of s with its required members only, and the path of each of them, as a
// field error names it.
func sample(t *testing.T, s *base.Schema) (any, []string) {
	t.Helper()
	switch {
	case len(s.OneOf) > 0:
		v, _ := sample(t, s.OneOf[0].Schema())
		return v, nil
	case len(s.AllOf) > 0:
		all, paths := map[string]any{}, []string(nil)
		for _, part := range s.AllOf {
			v, p := sample(t, part.Schema())
			maps.Copy(all, v.(map[string]any))
			paths = append(paths, p...)
		}
		return all, paths
	case slices.Contains(s.Type, "object"):
		obj, paths := map[string]any{}, []string(nil)
		for _, name := range s.Required {
			v, nested := sample(t, s.Properties.GetOrZero(name).Schema())
			obj[name] = v
			paths = append(paths, name)
			for _, n := range nested {
				paths = append(paths, name+"."+n)
			}
		}
		if len(s.Required) == 0 && s.AdditionalProperties != nil {
			obj["email"] = "ada@example.org"
		}
		return obj, paths
	case slices.Contains(s.Type, "array"):
		v, _ := sample(t, s.Items.A.Schema())
		return []any{v}, nil
	case slices.Contains(s.Type, "string") && s.Format == "uuid":
		return testUUID, nil
	case slices.Contains(s.Type, "string") && s.Format == "email":
		return "ada@example.org", nil
	case slices.Contains(s.Type, "string"):
		return "x", nil
	}
	t.Fatalf("a required field of type %v: requireFields cannot tell its zero value from a missing one", s.Type)
	return nil, nil
}

// unreached returns the path of each object in s, at path, that requires a field where requireFields
// does not look: in an optional field, a list, a map or a oneOf or anyOf. reached tells whether it
// looks at s itself.
func unreached(s *base.Schema, path string, reached bool) []string {
	var out []string
	if !reached && len(s.Required) > 0 {
		out = append(out, path)
	}
	for _, part := range s.AllOf {
		out = append(out, unreached(part.Schema(), path, reached)...)
	}
	for _, part := range slices.Concat(s.OneOf, s.AnyOf) {
		out = append(out, unreached(part.Schema(), path, false)...)
	}
	for name, field := range s.Properties.FromOldest() {
		out = append(out, unreached(field.Schema(), path+"."+name, reached && slices.Contains(s.Required, name))...)
	}
	if s.Items != nil && s.Items.A != nil {
		out = append(out, unreached(s.Items.A.Schema(), path+"[]", false)...)
	}
	if s.AdditionalProperties != nil && s.AdditionalProperties.A != nil {
		out = append(out, unreached(s.AdditionalProperties.A.Schema(), path+"{}", false)...)
	}
	return out
}

// TestRoutesRequiredFieldsReached: requireFields looks at every required field of the contract but
// those of a second factor, which its handlers check (secondFactorValue). A new one that it does not
// look at needs requireFields to learn it, or a check in the handler and its name here.
func TestRoutesRequiredFieldsReached(t *testing.T) {
	t.Parallel()

	for id, schema := range bodySchemas(t) {
		for _, path := range unreached(schema, id, true) {
			if !strings.HasSuffix(path, ".second_factor") {
				t.Errorf("%s requires a field that requireFields does not look at", path)
			}
		}
	}
}

// without returns a copy of v without the member at path, or with null there.
func without(v any, path string, null bool) any {
	obj := maps.Clone(v.(map[string]any))
	name, rest, nested := strings.Cut(path, ".")
	switch {
	case nested:
		obj[name] = without(obj[name], rest, null)
	case null:
		obj[name] = nil
	default:
		delete(obj, name)
	}
	return obj
}

// request returns a request with body for the operation id mounted under basePath.
func request(t *testing.T, basePath, id string, body any) *http.Request {
	t.Helper()
	op := gen.Operations[id]
	var raw []byte
	contentType := "application/json"
	if op.Form {
		form := url.Values{}
		for k, v := range body.(map[string]any) {
			form.Set(k, fmt.Sprint(v))
		}
		raw, contentType = []byte(form.Encode()), "application/x-www-form-urlencoded"
	} else {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(op.Method, basePath+pathParam.ReplaceAllString(op.Path, testUUID), bytes.NewReader(raw))
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Idempotency-Key", "k")
	return req
}

// send sends body to the operation id of a router whose every handler answers 501.
func send(t *testing.T, id string, body any) *httptest.ResponseRecorder {
	t.Helper()
	h, _ := router(t, "")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, request(t, "", id, body))
	return rec
}

// fieldErrors returns "<status> <code>" of a problem, then "<field> <code>" of each of its errors.
func fieldErrors(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	var p struct {
		Code   string
		Errors []struct{ Field, Code string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatalf("body is not JSON: %v: %s", err, rec.Body)
	}
	out := []string{fmt.Sprintf("%d %s", rec.Code, p.Code)}
	for _, e := range p.Errors {
		out = append(out, e.Field+" "+e.Code)
	}
	return out
}

// TestRoutesRequiredFields: on every operation of the contract, a body without a field that the
// contract requires, or with null there, answers 422 VALIDATION_FAILED naming the field (SDD §10)
// and reaches no handler; a body with the required fields alone reaches it. The token endpoint
// refuses in its own way (TDD-05 §2), so its handler gets every body.
func TestRoutesRequiredFields(t *testing.T) {
	t.Parallel()

	checked := 0
	for id, schema := range bodySchemas(t) {
		full, paths := sample(t, schema)
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			if rec := send(t, id, full); rec.Code != http.StatusNotImplemented {
				t.Errorf("with every required field: status %d, want 501: %s", rec.Code, rec.Body)
			}
		})
		for _, path := range paths {
			checked++
			for _, null := range []bool{false, true} {
				if null && gen.Operations[id].Form {
					continue // a form has no null
				}
				t.Run(fmt.Sprintf("%s/%s/null=%v", id, path, null), func(t *testing.T) {
					t.Parallel()
					rec := send(t, id, without(full, path, null))
					// The oneOf keeps a null, which its handler refuses (secondFactorValue).
					if id == "issueServiceToken" || null && path == "second_factor" {
						if rec.Code != http.StatusNotImplemented {
							t.Errorf("status %d, want the handler's 501: %s", rec.Code, rec.Body)
						}
						return
					}
					want := []string{"422 VALIDATION_FAILED", path + " required"}
					if null && path == "email" { // the type of an email does not bind a null
						want = want[:1]
					}
					if diff := cmp.Diff(want, fieldErrors(t, rec)); diff != "" {
						t.Errorf("answer (-want +got):\n%s", diff)
					}
				})
			}
		}
	}
	if checked < 50 {
		t.Errorf("checked %d required fields; the contract has more", checked)
	}
}

// TestRoutesRequiredFieldsAll: one answer names every missing field, in the order of the
// generated type, and an object without any member as the object. An empty string is a missing one.
func TestRoutesRequiredFieldsAll(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, id string
		body     any
		want     []string
	}{
		{"an empty body", "signIn", map[string]any{},
			[]string{"422 VALIDATION_FAILED", "client_id required", "identifier required", "password required"}},
		{"a null body", "verifyRegistrationCode", nil,
			[]string{"422 VALIDATION_FAILED", "code required", "handle required", "identifier_type required"}},
		{"an empty string", "completeRegistration", map[string]any{"handle": ""},
			[]string{"422 VALIDATION_FAILED", "handle required"}},
		{"an empty list is not missing", "setAccountRoles", map[string]any{"roles": []string{}}, []string{"501 "}},
		{"no required field", "updateMe", map[string]any{}, []string{"501 "}},
		{"an optional field's own fields", "changePassword",
			map[string]any{"current_password": "x", "new_password": "x", "second_factor": map[string]any{}}, []string{"501 "}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if diff := cmp.Diff(tt.want, fieldErrors(t, send(t, tt.id, tt.body))); diff != "" {
				t.Errorf("answer (-want +got):\n%s", diff)
			}
		})
	}
}

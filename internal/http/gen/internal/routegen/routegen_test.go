package main

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

const contractPath = "../../../../../api/openapi.yaml"

// fixture is a minimal contract with one person-facing and one service operation; tests replace
// the markers to break it.
const fixture = `openapi: 3.1.0
info: { title: t, version: '1' }
paths:
  /v1/me/sessions/{sessionId}:
    delete:
      operationId: revokeMySession
      SCOPE_ON_PERSON
      parameters:
        - { name: sessionId, in: path, required: true, schema: { type: string, format: uuid } }
      security:
        - bearer: []
      responses: { '204': { description: ok }, UNPROCESSABLE }
  /v1/introspect:
    post:
      operationId: introspectToken
      SERVICE_SCOPE
      security:
        - workload: []
        - serviceToken: []
      responses: { '200': { description: ok } }
  /v1/registrations:
    post:
      operationId: startRegistration
      security: []
      responses: { '201': { description: ok } }
webhooks:
  deliveryRequest:
    post:
      operationId: submitDeliveryRequest
      security:
        - workload: []
      responses: { '202': { description: ok } }
components:
  securitySchemes:
    bearer: { type: http, scheme: bearer }
    workload: { type: mutualTLS }
    serviceToken:
      type: oauth2
      flows:
        clientCredentials:
          tokenUrl: /v1/oauth/token
          scopes:
            tokens:introspect: Introspect access tokens
`

// declares422 is what the fixture's UNPROCESSABLE marker becomes, after a comma, by default.
const declares422 = ", '422': { description: invalid }"

func spec(personScope, serviceScope string) []byte {
	return specWith(personScope, serviceScope, declares422)
}

func specWith(personScope, serviceScope, unprocessable string) []byte {
	r := strings.NewReplacer("SCOPE_ON_PERSON", personScope, "SERVICE_SCOPE", serviceScope, ", UNPROCESSABLE", unprocessable)
	return []byte(r.Replace(fixture))
}

func TestOperations(t *testing.T) {
	t.Parallel()

	ok := []op{
		{ID: "introspectToken", Method: "POST", Path: "/v1/introspect", Scope: "tokens:introspect", Security: []string{"serviceToken", "workload"}},
		{ID: "revokeMySession", Method: "DELETE", Path: "/v1/me/sessions/{sessionId}", Security: []string{"bearer"}, Browser: true},
		{ID: "startRegistration", Method: "POST", Path: "/v1/registrations", Security: []string{}, Browser: true},
	}
	tests := []struct {
		name    string
		spec    []byte
		want    []op
		wantErr []string // substrings of the error; nil for none
	}{
		{name: "valid", spec: spec("", "x-auth1-scope: tokens:introspect"), want: ok},
		{name: "service operation without a scope", spec: spec("", ""),
			wantErr: []string{"introspectToken", "x-auth1-scope"}},
		{name: "scope on a person-facing operation", spec: spec("x-auth1-scope: tokens:introspect", "x-auth1-scope: tokens:introspect"),
			wantErr: []string{"revokeMySession", "x-auth1-scope"}},
		{name: "undeclared scope", spec: spec("", "x-auth1-scope: tokens:mint"),
			wantErr: []string{"introspectToken", "tokens:mint"}},
		{name: "parameters without 422", spec: specWith("", "x-auth1-scope: tokens:introspect", ""),
			wantErr: []string{"revokeMySession", "422"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := operations(tt.spec)
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("operations: %v", err)
				}
				if diff := cmp.Diff(tt.want, got); diff != "" {
					t.Errorf("operations (-want +got):\n%s", diff)
				}
				return
			}
			if err == nil {
				t.Fatalf("operations: no error, want one containing %q", tt.wantErr)
			}
			for _, s := range tt.wantErr {
				if !strings.Contains(err.Error(), s) {
					t.Errorf("error %q does not contain %q", err, s)
				}
			}
		})
	}
}

// idempotencyKey is the Idempotency-Key header parameter, as the contract declares it.
const idempotencyKey = "- { name: Idempotency-Key, in: header, required: true, schema: { type: string } }"

// TestOperationsIdempotent: an operation taking Idempotency-Key is Idempotent, and only a service
// operation may take it, because a key belongs to its caller (TDD-05 §4).
func TestOperationsIdempotent(t *testing.T) {
	t.Parallel()

	service := strings.Replace(string(spec("", "x-auth1-scope: tokens:introspect")),
		"      responses: { '200': { description: ok } }",
		"      parameters:\n        "+idempotencyKey+"\n      responses: { '200': { description: ok }, '422': { description: invalid } }", 1)
	ops, err := operations([]byte(service))
	if err != nil {
		t.Fatalf("operations: %v", err)
	}
	for _, o := range ops {
		if want := o.ID == "introspectToken"; o.Idempotent != want {
			t.Errorf("%s: Idempotent = %v, want %v", o.ID, o.Idempotent, want)
		}
	}

	person := strings.Replace(string(spec("", "x-auth1-scope: tokens:introspect")),
		"        - { name: sessionId,", "        "+idempotencyKey+"\n        - { name: sessionId,", 1)
	if _, err := operations([]byte(person)); err == nil || !strings.Contains(err.Error(), "revokeMySession") ||
		!strings.Contains(err.Error(), "Idempotency-Key") {
		t.Errorf("Idempotency-Key on a person-facing operation: err = %v, want one naming revokeMySession and Idempotency-Key", err)
	}
}

// TestContract runs the generator's rules on api/openapi.yaml, and checks that removing one
// service operation's scope fails them.
func TestContract(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := operations(raw)
	if err != nil {
		t.Fatalf("operations: %v", err)
	}
	var found bool
	for _, o := range ops {
		if o.ID == "introspectToken" {
			found = true
			if diff := cmp.Diff(op{ID: "introspectToken", Method: "POST", Path: "/v1/introspect", Scope: "tokens:introspect",
				Security: []string{"serviceToken", "workload"}, Form: true}, o); diff != "" {
				t.Errorf("introspectToken (-want +got):\n%s", diff)
			}
		}
		if o.ID == "submitDeliveryRequest" {
			t.Error("the webhook submitDeliveryRequest is listed; auth1 sends it, it does not serve it")
		}
	}
	if !found {
		t.Fatal("introspectToken is missing")
	}

	broken := bytes.Replace(raw, []byte("      x-auth1-scope: tokens:introspect\n"), nil, 1)
	if bytes.Equal(broken, raw) {
		t.Fatal("the contract has no x-auth1-scope line for introspectToken")
	}
	if _, err := operations(broken); err == nil || !strings.Contains(err.Error(), "introspectToken") {
		t.Errorf("without introspectToken's scope: err = %v, want one naming introspectToken", err)
	}
}

// TestRoutesDeterministic checks that the generated source is stable, so that the CI staleness
// check does not flap, and that it carries the generated-code header.
func TestRoutesDeterministic(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	var outs [2][]byte
	for i := range outs {
		ops, err := operations(raw)
		if err != nil {
			t.Fatal(err)
		}
		if outs[i], err = routes(ops); err != nil {
			t.Fatalf("routes: %v", err)
		}
	}
	if !bytes.Equal(outs[0], outs[1]) {
		t.Error("two runs generated different source")
	}
	if want := "// Code generated by routegen from api/openapi.yaml. DO NOT EDIT.\n"; !bytes.HasPrefix(outs[0], []byte(want)) {
		t.Errorf("source does not start with %q", want)
	}
	if !bytes.Contains(outs[0], []byte(`"introspectToken":`)) {
		t.Error("source has no entry for introspectToken")
	}
}

// TestStub checks the stub source: one method per operation, in the strict server's names.
func TestStub(t *testing.T) {
	t.Parallel()

	src, err := stub([]op{{ID: "introspectToken"}, {ID: "getMe"}})
	if err != nil {
		t.Fatalf("stub: %v", err)
	}
	for _, want := range []string{
		"// Code generated by routegen from api/openapi.yaml. DO NOT EDIT.\n",
		"func (Stub) IntrospectToken(context.Context, IntrospectTokenRequestObject) (IntrospectTokenResponseObject, error) {\n\treturn nil, ErrNotImplemented\n}",
		"func (Stub) GetMe(context.Context, GetMeRequestObject) (GetMeResponseObject, error) {",
	} {
		if !bytes.Contains(src, []byte(want)) {
			t.Errorf("stub source does not contain %q:\n%s", want, src)
		}
	}
}

// TestOperationsForm: exactly the form-encoded operations are marked Form.
func TestOperationsForm(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := operations(raw)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, o := range ops {
		if o.Form {
			got = append(got, o.ID)
		}
	}
	if want := []string{"introspectToken", "issueServiceToken"}; !slices.Equal(got, want) {
		t.Errorf("Form operations = %v, want %v", got, want)
	}
}

// TestOperationsBrowser: an operation is a browser operation, under TDD-04 §4.2's Origin and
// Content-Type rules, when it is not a service operation and its body, if any, is JSON; the
// form-encoded client-credentials token endpoint is not one.
func TestOperationsBrowser(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := operations(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"signIn": true, "refreshSession": true, "signOut": true, "getMe": true, "completeSignIn": true,
		"issueServiceToken": false, "introspectToken": false, "setAccountStatus": false}
	seen := 0
	for _, o := range ops {
		if w, ok := want[o.ID]; ok {
			seen++
			if o.Browser != w {
				t.Errorf("%s: Browser = %v, want %v", o.ID, o.Browser, w)
			}
		}
	}
	if seen != len(want) {
		t.Errorf("found %d of the %d operations", seen, len(want))
	}
}

// TestOperationsRestricted: x-auth1-restricted: true marks a bearer operation a restricted
// session's token may call (TDD-04 §1); it is refused on an operation without bearer, and with
// any value but true.
func TestOperationsRestricted(t *testing.T) {
	t.Parallel()

	base := string(spec("", "x-auth1-scope: tokens:introspect"))
	onPerson := strings.Replace(base, "      operationId: revokeMySession\n", "      operationId: revokeMySession\n      x-auth1-restricted: true\n", 1)
	ops, err := operations([]byte(onPerson))
	if err != nil {
		t.Fatalf("operations: %v", err)
	}
	for _, o := range ops {
		if want := o.ID == "revokeMySession"; o.Restricted != want {
			t.Errorf("%s: Restricted = %v, want %v", o.ID, o.Restricted, want)
		}
	}

	tests := []struct{ name, spec, id string }{
		{"without bearer", strings.Replace(base, "      operationId: startRegistration\n", "      operationId: startRegistration\n      x-auth1-restricted: true\n", 1), "startRegistration"},
		{"not true", strings.Replace(onPerson, "x-auth1-restricted: true", "x-auth1-restricted: false", 1), "revokeMySession"},
		{"a string", strings.Replace(onPerson, "x-auth1-restricted: true", "x-auth1-restricted: 'yes'", 1), "revokeMySession"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := operations([]byte(tt.spec)); err == nil || !strings.Contains(err.Error(), tt.id) ||
				!strings.Contains(err.Error(), "x-auth1-restricted") {
				t.Errorf("err = %v, want one naming %s and x-auth1-restricted", err, tt.id)
			}
		})
	}
}

// TestContractRestricted: in api/openapi.yaml exactly the four operations of TDD-04 §1 accept a
// restricted session's token.
func TestContractRestricted(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(contractPath)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := operations(raw)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, o := range ops {
		if o.Restricted {
			got = append(got, o.ID)
		}
	}
	if diff := cmp.Diff([]string{"getMe", "listMySessions", "revokeMySession", "signOut"}, got); diff != "" {
		t.Errorf("restricted operations (-want +got):\n%s", diff)
	}
}

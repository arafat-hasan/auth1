package main

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"go/format"
	"slices"
	"strings"
	"text/template"

	"github.com/pb33f/libopenapi"
)

// scopeExtension names the scope a service operation requires (TDD-05 §3).
const scopeExtension = "x-auth1-scope"

// restrictedExtension marks a bearer operation a restricted session's token may call (TDD-04 §1).
const restrictedExtension = "x-auth1-restricted"

// idempotencyHeader is the header that makes an operation idempotent (TDD-05 §4).
const idempotencyHeader = "Idempotency-Key"

// serviceSchemes are the security schemes that make an operation a service operation.
var serviceSchemes = []string{"workload", "serviceToken"}

// op is one served operation of the contract.
type op struct {
	ID       string
	Method   string   // upper case
	Path     string   // the path template, which is also the Chi pattern
	Scope    string   // x-auth1-scope; "" when there is none
	Security []string // the names of the schemes the operation accepts, sorted
	// Idempotent is true when the operation takes the Idempotency-Key header.
	Idempotent bool
	// Browser is true when a browser may call the operation: it is not a service operation, and
	// its request body, if any, is JSON (TDD-04 §4.2).
	Browser bool
	// Form is true when the request body is application/x-www-form-urlencoded.
	Form bool
	// Restricted is true when a restricted session's token may call the operation
	// (x-auth1-restricted: true; TDD-04 §1).
	Restricted bool
}

// operations reads the served operations of an OpenAPI document, sorted by id, and checks the
// scope rules: a service operation has an x-auth1-scope, no other operation has one, and every
// scope is one of the serviceToken scheme's declared scopes. Only a bearer operation may carry
// x-auth1-restricted, and only as true. Only a service operation may take
// Idempotency-Key, because a key belongs to its caller. An operation that takes parameters
// or a body must also declare the 422 that a binding failure answers. Webhooks are left out: auth1 sends
// them, it does not serve them.
func operations(spec []byte) ([]op, error) {
	doc, err := libopenapi.NewDocument(spec)
	if err != nil {
		return nil, fmt.Errorf("parse the document: %w", err)
	}
	model, err := doc.BuildV3Model()
	if err != nil {
		return nil, fmt.Errorf("build the model: %w", err)
	}
	declared := map[string]bool{}
	if model.Model.Components != nil {
		if s, ok := model.Model.Components.SecuritySchemes.Get("serviceToken"); ok &&
			s.Flows != nil && s.Flows.ClientCredentials != nil {
			for scope := range s.Flows.ClientCredentials.Scopes.KeysFromOldest() {
				declared[scope] = true
			}
		}
	}

	var (
		ops  []op
		errs []error
	)
	if model.Model.Paths == nil {
		return nil, errors.New("the document has no paths")
	}
	for path, item := range model.Model.Paths.PathItems.FromOldest() {
		for method, o := range item.GetOperations().FromOldest() {
			cur := op{ID: o.OperationId, Method: strings.ToUpper(method), Path: path, Security: []string{}}
			if cur.ID == "" {
				errs = append(errs, fmt.Errorf("%s %s has no operationId", cur.Method, path))
				continue
			}
			for _, req := range o.Security {
				for name := range req.Requirements.KeysFromOldest() {
					if !slices.Contains(cur.Security, name) {
						cur.Security = append(cur.Security, name)
					}
				}
			}
			slices.Sort(cur.Security)
			if n, ok := o.Extensions.Get(scopeExtension); ok && n != nil {
				cur.Scope = n.Value
			}
			if n, ok := o.Extensions.Get(restrictedExtension); ok && n != nil {
				switch {
				case n.Tag != "!!bool" || n.Value != "true":
					errs = append(errs, fmt.Errorf("%s: %s must be true", cur.ID, restrictedExtension))
				case !slices.Contains(cur.Security, "bearer"):
					errs = append(errs, fmt.Errorf("%s: %s on an operation without bearer", cur.ID, restrictedExtension))
				default:
					cur.Restricted = true
				}
			}
			for _, p := range slices.Concat(item.Parameters, o.Parameters) {
				if p != nil && p.In == "header" && p.Name == idempotencyHeader {
					cur.Idempotent = true
				}
			}

			// gen.Routes answers a parameter or body it cannot bind with 422, so the operation must
			// declare it.
			binds := len(o.Parameters) > 0 || len(item.Parameters) > 0 || o.RequestBody != nil
			if binds && (o.Responses == nil || o.Responses.Codes.GetOrZero("422") == nil) {
				errs = append(errs, fmt.Errorf("%s: takes parameters or a body but does not declare 422", cur.ID))
			}

			service := slices.ContainsFunc(cur.Security, func(s string) bool { return slices.Contains(serviceSchemes, s) })
			switch {
			case service && cur.Scope == "":
				errs = append(errs, fmt.Errorf("%s: a service operation without %s", cur.ID, scopeExtension))
			case !service && cur.Scope != "":
				errs = append(errs, fmt.Errorf("%s: %s on an operation that is not a service operation", cur.ID, scopeExtension))
			case cur.Scope != "" && !declared[cur.Scope]:
				errs = append(errs, fmt.Errorf("%s: %s %q is not a scope of the serviceToken scheme", cur.ID, scopeExtension, cur.Scope))
			}
			cur.Browser = !service && (o.RequestBody == nil || o.RequestBody.Content.GetOrZero("application/json") != nil)
			cur.Form = o.RequestBody != nil && o.RequestBody.Content.GetOrZero("application/x-www-form-urlencoded") != nil
			if cur.Idempotent && !service {
				errs = append(errs, fmt.Errorf("%s: %s on an operation that is not a service operation", cur.ID, idempotencyHeader))
			}
			ops = append(ops, cur)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	slices.SortFunc(ops, func(a, b op) int { return cmp.Compare(a.ID, b.ID) })
	return ops, nil
}

var routesTemplate = template.Must(template.New("routes").Parse(`// Code generated by routegen from api/openapi.yaml. DO NOT EDIT.

package gen

// Operation is the route metadata of one operation of api/openapi.yaml.
type Operation struct {
	Method   string   // the HTTP method
	Path     string   // the path template, which is also the Chi pattern below http.base_path
	Scope    string   // x-auth1-scope: the scope a service caller needs; "" for other operations
	Security []string // the security schemes the operation accepts; empty for a public one
	// Idempotent is true for an operation taking the Idempotency-Key header (TDD-05 §4).
	Idempotent bool
	// Browser is true for an operation a browser may call: not a service operation, and its
	// request body, if any, is JSON. TDD-04 §4.2's Origin and Content-Type rules apply to it.
	Browser bool
	// Form is true for an operation whose request body is application/x-www-form-urlencoded. Such
	// an operation takes no query string (Routes refuses one), as the binder reads the query too.
	Form bool
	// Restricted is true for a bearer operation a restricted session's token may call
	// (x-auth1-restricted; TDD-04 §1). Every other bearer operation refuses it.
	Restricted bool
}

// Operations maps each served operation's id to its route metadata.
var Operations = map[string]Operation{
{{- range .}}
	{{printf "%q" .ID}}: {Method: {{printf "%q" .Method}}, Path: {{printf "%q" .Path}}, Scope: {{printf "%q" .Scope}}, Security: []string{ {{- range $i, $s := .Security}}{{if $i}}, {{end}}{{printf "%q" $s}}{{end -}} }{{if .Idempotent}}, Idempotent: true{{end}}{{if .Browser}}, Browser: true{{end}}{{if .Form}}, Form: true{{end}}{{if .Restricted}}, Restricted: true{{end}}},
{{- end}}
}
`))

var stubTemplate = template.Must(template.New("stub").Funcs(template.FuncMap{"export": export}).Parse(`// Code generated by routegen from api/openapi.yaml. DO NOT EDIT.

package gen

import "context"

// Stub answers every operation with ErrNotImplemented. A handler embeds it, so that the
// operations it does not implement yet still satisfy StrictServerInterface.
type Stub struct{}
{{range .}}{{$n := export .ID}}
// {{$n}} returns ErrNotImplemented.
func (Stub) {{$n}}(context.Context, {{$n}}RequestObject) ({{$n}}ResponseObject, error) {
	return nil, ErrNotImplemented
}
{{end}}`))

// export returns the name oapi-codegen gives an operation id: its first letter in upper case.
func export(id string) string {
	return strings.ToUpper(id[:1]) + id[1:]
}

// routes returns the source of routes_gen.go.
func routes(ops []op) ([]byte, error) {
	return render(routesTemplate, ops)
}

// stub returns the source of stub_gen.go.
func stub(ops []op) ([]byte, error) {
	return render(stubTemplate, ops)
}

// render executes t on ops and formats the result as Go source.
func render(t *template.Template, ops []op) ([]byte, error) {
	var buf bytes.Buffer
	if err := t.Execute(&buf, ops); err != nil {
		return nil, fmt.Errorf("execute the %s template: %w", t.Name(), err)
	}
	src, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("format the %s source: %w", t.Name(), err)
	}
	return src, nil
}

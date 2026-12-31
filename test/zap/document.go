package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/arafat-hasan/auth1/internal/http/gen"
)

const (
	target = "http://auth1:8080" // auth1 on the stack's network
	wrk    = "/zap/wrk"          // where ZAP sees the work directory
)

// The files of the work directory.
const (
	documentFile = "openapi.yaml"
	planFile     = "plan.yaml"
	importedFile = "imported.har" // the contract's requests, before the active scan
	seededFile   = "seeded.log"   // auth1's own before ZAP started, by scripts/zap.sh
	logFile      = "auth1.log"    // auth1's own after it, by scripts/zap.sh
	zapLogFile   = "zap.log"      // ZAP's own, by scripts/zap.sh
	reportFile   = "report.json"
	pageFile     = "report.html"
)

// write makes the examples and writes the document and the plan for ZAP.
func (s *seeder) write(contract, work string) error {
	raw, err := os.ReadFile(contract) //nolint:gosec // the caller's
	if err != nil {
		return err
	}
	examples, err := s.examples()
	if err != nil {
		return err
	}
	doc, err := document(raw, examples)
	if err != nil {
		return err
	}
	plan, err := yaml.Marshal(scanPlan(examples))
	if err != nil {
		return err
	}
	for name, data := range map[string][]byte{documentFile: doc, planFile: plan} {
		// ZAP's container runs as another user.
		if err := os.WriteFile(filepath.Join(work, name), data, 0o644); err != nil { //nolint:gosec // see above
			return err
		}
	}
	return nil
}

// document is the contract with each operation's example in place of the ones it has, so that what
// ZAP builds from it is a request that succeeds. Nothing else of the contract changes.
func document(contract []byte, examples map[string]example) ([]byte, error) {
	var doc obj
	if err := yaml.Unmarshal(contract, &doc); err != nil {
		return nil, err
	}
	shared, err := at(doc, "components", "parameters")
	if err != nil {
		return nil, err
	}
	doc["servers"] = []any{obj{"url": target}}
	for id, op := range gen.Operations {
		ex, ok := examples[id]
		if !ok {
			return nil, fmt.Errorf("%s has no example", id)
		}
		node, err := at(doc, "paths", op.Path, strings.ToLower(op.Method))
		if err != nil {
			return nil, err
		}
		if err := setParameters(node, shared, ex.params); err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		if ex.body == nil {
			continue
		}
		content, err := at(node, "requestBody", "content")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", id, err)
		}
		for media, c := range content {
			if media == formType {
				c.(obj)["schema"] = formSchema(ex.body)
				continue
			}
			c.(obj)["example"] = ex.body
		}
	}
	return yaml.Marshal(doc)
}

const formType = "application/x-www-form-urlencoded"

// formSchema is the schema of a form with these values: ZAP builds a form from the examples of its
// fields alone.
func formSchema(values obj) obj {
	fields := obj{}
	for name, v := range values {
		fields[name] = obj{"type": "string", "example": v}
	}
	return obj{"type": "object", "properties": fields}
}

// at returns the mapping at a path of keys.
func at(node obj, keys ...string) (obj, error) {
	for _, k := range keys {
		next, ok := node[k].(obj)
		if !ok {
			return nil, fmt.Errorf("the document has no %q in %s", k, strings.Join(keys, " → "))
		}
		node = next
	}
	return node, nil
}

// setParameters writes the operation's parameters out with their values. A parameter without one is
// left out if it may be: ZAP would invent a value. A cookie is left to the plan.
func setParameters(op, shared obj, values map[string]string) error {
	params, _ := op["parameters"].([]any)
	out, used := []any{}, 0
	for _, p := range params {
		param, _ := p.(obj)
		if ref, ok := param["$ref"].(string); ok {
			param, _ = shared[ref[strings.LastIndex(ref, "/")+1:]].(obj)
		}
		name, _ := param["name"].(string)
		value, ok := values[name]
		required, _ := param["required"].(bool)
		switch {
		case ok:
			used++
		case name == idempotencyKey:
			value = keyPlaceholder
		case required:
			return fmt.Errorf("no value for the parameter %q", name)
		default:
			continue
		}
		with := obj{"example": value}
		for k, v := range param {
			with[k] = v
		}
		out = append(out, with)
	}
	if used != len(values) {
		return fmt.Errorf("a value for a parameter it does not have, in %v", values)
	}
	op["parameters"] = out
	return nil
}

const (
	idempotencyKey = "Idempotency-Key"
	keyPlaceholder = "replaced-by-the-plan"
)

// scanPlan is ZAP's automation plan: the credentials of each path, the contract's requests with the
// passive rules on them, then the active rules.
func scanPlan(examples map[string]example) obj {
	file := func(name string) string { return wrk + "/" + name }
	report := func(template, name string) obj {
		return obj{"type": "report", "parameters": obj{"template": template, "reportDir": wrk, "reportFile": name, "reportTitle": "auth1"}}
	}
	return obj{
		"env": obj{
			"contexts":   []any{obj{"name": "auth1", "urls": []any{target}, "includePaths": []any{target + ".*"}}},
			"parameters": obj{"failOnError": true, "failOnWarning": false, "progressToStdout": true},
		},
		"jobs": []any{
			obj{"type": "replacer", "parameters": obj{"deleteAllRules": true}, "rules": headers(examples)},
			obj{"type": "passiveScan-config", "parameters": obj{"maxAlertsPerRule": 0, "scanOnlyInScope": false, "enableTags": false}},
			obj{"type": "openapi", "parameters": obj{"apiFile": file(documentFile), "targetUrl": target, "context": "auth1"}},
			obj{"type": "passiveScan-wait", "parameters": obj{"maxDuration": 5}},
			obj{"type": "export", "parameters": obj{"context": "auth1", "type": "har", "source": "history", "fileName": file(importedFile)}},
			obj{"type": "activeScan", "parameters": obj{"context": "auth1", "threadPerHost": 8},
				"policyDefinition": obj{"defaultStrength": "medium", "defaultThreshold": "medium", "rules": []any{
					// Drives a browser against pages; auth1 has none.
					obj{"id": 40026, "name": "Cross Site Scripting (DOM Based)", "threshold": "off"},
					// Needs a service outside the stack that the attacked host calls; ZAP skips it without one.
					obj{"id": 40043, "name": "Log4Shell", "threshold": "off"},
				}}},
			obj{"type": "passiveScan-wait", "parameters": obj{"maxDuration": 10}},
			report("traditional-json", reportFile),
			report("traditional-html", pageFile),
		},
	}
}

// headers has the replacer rules that authenticate each path. ZAP applies them to every request it
// sends, those of the active scan included.
func headers(examples map[string]example) []any {
	var rules []any
	set := map[string]bool{}
	add := func(path, header string, rule obj) {
		name := header + " on " + path
		if set[name] {
			return
		}
		set[name] = true
		rule["description"], rule["url"] = name, "^"+pathPattern(target+path)+`(\?.*)?$`
		rules = append(rules, rule)
	}
	set1 := func(path, header, value string) {
		add(path, header, obj{"matchType": "req_header", "matchString": header, "replacementString": value})
	}
	for _, id := range ids() {
		op := gen.Operations[id]
		if op.IsBearer() {
			set1(op.Path, "Authorization", "Bearer "+examples[id].token)
		}
		if op.Scope != "" {
			set1(op.Path, "X-Forwarded-Client-Cert", "URI="+support)
		}
		if op.Idempotent {
			// Else every request after the first is a replay, or refused as one.
			add(op.Path, idempotencyKey, obj{"matchType": "req_header_str", "matchString": keyPlaceholder,
				"replacementString": "zap-{{UUID}}", "tokenProcessing": true})
		}
	}
	return rules
}

// ids are the operations of the contract in a fixed order.
func ids() []string {
	out := make([]string, 0, len(gen.Operations))
	for id := range gen.Operations {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

var parameter = regexp.MustCompile(`\\\{[A-Za-z]+\\\}`)

// pathPattern is a regular expression for a path template, or for a URL with one.
func pathPattern(template string) string {
	return parameter.ReplaceAllString(regexp.QuoteMeta(template), `[^/?]+`)
}

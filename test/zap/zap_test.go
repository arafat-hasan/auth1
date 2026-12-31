package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/arafat-hasan/auth1/internal/http/gen"
)

// scanned is a scan that covers everything: each operation once with success, then attacked.
func scanned() (imported []exchange, served map[string]int) {
	served = map[string]int{}
	for _, id := range ids() {
		op := gen.Operations[id]
		imported = append(imported, exchange{method: op.Method, path: parameterValue(op.Path), status: 200})
		served[op.Method+" "+op.Path] = minRequests
	}
	return imported, served
}

func parameterValue(path string) string {
	return regexp.MustCompile(`\{[A-Za-z]+\}`).ReplaceAllString(path, "019b0000-0000-7000-8000-000000000001")
}

func TestReadLog(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "auth1.log")
	log := `{"level":"INFO","msg":"request","method":"GET","route":"/v1/me","status":200}

{"level":"INFO","msg":"request","method":"GET","route":"/v1/me","status":401}
{"level":"INFO","msg":"request","method":"GET","route":"/v1/me","status":429}
{"level":"WARN","msg":"something"}
{"level":"ERROR","msg":"request","method":"GET","route":"/v1/me","status":503,"request_id":"a"}
{"level":"ERROR","msg":"audit write failed","action":"sign_in","error":"syntax error"}
{"level":"ERROR","msg":"audit write failed","action":"sign_in","error":"syntax error"}
panic: runtime error: index out of range
goroutine 88 [running]:
`
	if err := os.WriteFile(file, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readLog(file)
	if err != nil {
		t.Fatal(err)
	}
	want := serverLog{
		requests: map[string]int{"GET /v1/me": 2},
		faults: map[string]int{"request GET /v1/me": 1, "audit write failed sign_in syntax error": 2,
			"lines that are no log record, the first: panic: runtime error: index out of range": 2},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("readLog = %+v; want %+v", got, want)
	}
}

func TestReached(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		operation string
		status    int
		want      bool
	}{
		{"getMe", 200, true},
		{"getMe", 401, false},
		{"getMe", 429, false},
		{"startEmailChange", 403, true}, // REAUTHENTICATION_REQUIRED, of the use case
		{"deleteAccount", 204, true},
		{"deleteAccount", 422, true},
		{"deleteAccount", 401, false},
		{"deleteAccount", 403, false},
		{"signIn", 401, true}, // INVALID_CREDENTIALS, of the use case
		{"refreshSession", 401, true},
		{"signIn", 429, false},
		{"resolveDeliveryReferences", 200, false}, // the fake notification service's
		{"resolveDeliveryReferences", 422, true},
		{"resolveDeliveryReferences", 403, false},
	} {
		if got := reached(routeOf(tt.operation), tt.status); got != tt.want {
			t.Errorf("%s answered %d: reached %t; want %t", tt.operation, tt.status, got, tt.want)
		}
	}
}

func TestCoverage(t *testing.T) {
	t.Parallel()

	of := func(list []exchange, id string) int {
		return slices.IndexFunc(list, func(e exchange) bool { return operationOf(e) == id })
	}
	accepted := []acceptedAnswer{{Operation: "confirmEnrolment", Status: 400, Code: "CODE_INVALID"}}
	for name, tt := range map[string]struct {
		change func(imported []exchange, served map[string]int) ([]exchange, map[string]int)
		want   string // in the one thing missing; "" for full coverage
	}{
		"everything": {func(i []exchange, s map[string]int) ([]exchange, map[string]int) { return i, s }, ""},
		"never sent": {func(i []exchange, s map[string]int) ([]exchange, map[string]int) {
			n := of(i, "getMe")
			return slices.Delete(i, n, n+1), s
		}, "getMe (GET /v1/me) was never sent"},
		"refused before the handler": {func(i []exchange, s map[string]int) ([]exchange, map[string]int) {
			e := &i[of(i, "deleteAccount")]
			e.status, e.code = 403, "CALLER_NOT_ALLOWED"
			return i, s
		}, "deleteAccount (DELETE /v1/accounts/{accountId}) never succeeded: 403 CALLER_NOT_ALLOWED"},
		"refused without a code": {func(i []exchange, s map[string]int) ([]exchange, map[string]int) {
			i[of(i, "issueServiceToken")].status = 429
			return i, s
		}, "issueServiceToken (POST /v1/oauth/token) never succeeded: 429"},
		"a server fault": {func(i []exchange, s map[string]int) ([]exchange, map[string]int) {
			i[of(i, "signIn")].status = 503
			return i, s
		}, "signIn (POST /v1/sessions) never succeeded: 503"},
		"not modified": {func(i []exchange, s map[string]int) ([]exchange, map[string]int) {
			i[of(i, "getJwks")].status = 304
			return i, s
		}, ""},
		"an accepted answer": {func(i []exchange, s map[string]int) ([]exchange, map[string]int) {
			e := &i[of(i, "confirmEnrolment")]
			e.status, e.code = 400, "CODE_INVALID"
			return i, s
		}, ""},
		"an accepted status with another code": {func(i []exchange, s map[string]int) ([]exchange, map[string]int) {
			e := &i[of(i, "confirmEnrolment")]
			e.status, e.code = 400, "VALIDATION_FAILED"
			return i, s
		}, "never succeeded: 400 VALIDATION_FAILED"},
		"an accepted code with another status": {func(i []exchange, s map[string]int) ([]exchange, map[string]int) {
			e := &i[of(i, "confirmEnrolment")]
			e.status, e.code = 410, "CODE_INVALID"
			return i, s
		}, "never succeeded: 410 CODE_INVALID"},
		"another operation's accepted answer": {func(i []exchange, s map[string]int) ([]exchange, map[string]int) {
			e := &i[of(i, "verifySignInOtp")]
			e.status, e.code = 400, "CODE_INVALID"
			return i, s
		}, "verifySignInOtp (POST /v1/sessions/otp/verify) never succeeded: 400 CODE_INVALID"},
		"never attacked": {func(i []exchange, s map[string]int) ([]exchange, map[string]int) {
			s["PATCH /v1/me"] = 2
			return i, s
		}, "updateMe (PATCH /v1/me) was not attacked by the active scan: 2 requests reached it"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			imported, served := tt.change(scanned())
			missing, _ := coverage(imported, served, rules{Accept: accepted})
			if tt.want == "" && len(missing) != 0 || tt.want != "" && (len(missing) != 1 || !strings.Contains(missing[0], tt.want)) {
				t.Errorf("missing %q; want %q", missing, tt.want)
			}
		})
	}
	if missing, _ := coverage(nil, nil, rules{}); len(missing) != len(gen.Operations) {
		t.Errorf("an empty scan misses %d operations; want all %d", len(missing), len(gen.Operations))
	}
}

func TestCoverageOnce(t *testing.T) {
	t.Parallel()
	r := rules{Once: []onceOperation{{Operation: "signOut"}}}
	imported, served := scanned()
	if missing, stale := coverage(imported, served, r); len(missing) != 0 || len(stale) != 1 || !strings.Contains(stale[0], "signOut") {
		t.Errorf("attacked: missing %q, stale %q; want signOut stale", missing, stale)
	}
	served[routeOf("signOut")] = 1
	if missing, stale := coverage(imported, served, r); len(missing)+len(stale) != 0 {
		t.Errorf("reached once: missing %q, stale %q; want none", missing, stale)
	}
	imported = slices.DeleteFunc(imported, func(e exchange) bool { return operationOf(e) == "signOut" })
	if missing, _ := coverage(imported, served, r); len(missing) != 1 || !strings.Contains(missing[0], "was never sent") {
		t.Errorf("never sent: missing %q", missing)
	}
}

func TestScannerFaults(t *testing.T) {
	t.Parallel()
	const (
		at    = "2026-12-31 19:03:22,223 [ZAP-Scanner-0] "
		start = at + "INFO  HostProcess - start host http://auth1:8080 | ShellShockScanRule strength MEDIUM threshold MEDIUM\n"
		end   = "http://auth1:8080 | ShellShockScanRule in 1.273s with 204 message(s) sent and 0 alert(s) raised.\n"
		done  = at + "INFO  HostProcess - completed host/plugin " + end
	)
	for name, tt := range map[string]struct{ log, want string }{
		"completed": {start + done, ""},
		"empty":     {"", "no active rule started"},
		"cut off":   {start, "ShellShockScanRule did not complete"},
		"stopped":   {start + at + "INFO  HostProcess - stopped host/plugin " + end, "ShellShockScanRule did not complete"},
		"skipped":   {start + at + "INFO  HostProcess - skipped plugin [a reason] " + end, "ShellShockScanRule did not complete"},
		"an error":  {start + done + at + "ERROR HostProcess - An error occurred while active scanning:\n", "An error occurred"},
	} {
		got := scannerFaults([]byte(tt.log))
		if tt.want == "" && len(got) != 0 || tt.want != "" && (len(got) != 1 || !strings.Contains(got[0], tt.want)) {
			t.Errorf("%s: %q; want %q", name, got, tt.want)
		}
	}
}

// TestCheck judges whole scans: a clean one passes, and each thing that can be wrong fails it alone.
func TestCheck(t *testing.T) {
	t.Parallel()
	const reason = "reason: A reason that is long enough to say something about it"
	var entries, requests []string
	for _, id := range ids() {
		op := gen.Operations[id]
		entries = append(entries, fmt.Sprintf(`{"request":{"method":%q,"url":%q},"response":{"status":200}}`, op.Method, target+parameterValue(op.Path)))
		line := fmt.Sprintf(`{"level":"INFO","msg":"request","method":%q,"route":%q,"status":422}`, op.Method, op.Path)
		requests = append(requests, slices.Repeat([]string{line}, minRequests)...)
	}
	archive := func(entries []string) string { return `{"log":{"entries":[` + strings.Join(entries, ",") + `]}}` }
	log := strings.Join(requests, "\n") + "\n"
	alert := `{"site":[{"alerts":[{"pluginid":"10021","name":"Sniff","riskcode":"3","instances":[{"uri":"http://auth1:8080/v1/me","method":"GET"}]}]}]}`

	for name, change := range map[string]map[string]string{
		"clean":                 {},
		"an alert":              {reportFile: alert},
		"no report":             {reportFile: ""},
		"an operation not sent": {importedFile: archive(entries[1:])},
		"not attacked":          {logFile: strings.Join(requests[1:], "\n")},
		"only seeded":           {seededFile: log},
		"a stale rule":          {"rules.yaml": "ignore: [{plugin: 1, name: X, all: true, " + reason + "}]"},
		"a stale once":          {"rules.yaml": "once: [{operation: signOut, " + reason + "}]"},
		"an error of auth1":     {logFile: log + `{"level":"ERROR","msg":"audit write failed"}`},
		"a panic of auth1":      {logFile: log + "panic: runtime error"},
		"a scanner that broke":  {zapLogFile: "x [y] INFO  HostProcess - start host http://auth1:8080 | R strength MEDIUM\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{
				importedFile: archive(entries), seededFile: "", logFile: log, reportFile: `{"site":[{"alerts":[]}]}`, "rules.yaml": "",
				zapLogFile: "x [y] INFO  HostProcess - start host http://auth1:8080 | R strength MEDIUM\n" +
					"x [y] INFO  HostProcess - completed host/plugin http://auth1:8080 | R in 1s\n",
			}
			maps.Copy(files, change)
			dir := t.TempDir()
			for file, content := range files {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := check(dir, filepath.Join(dir, "rules.yaml")); (err != nil) != (name != "clean") {
				t.Errorf("check = %v", err)
			}
		})
	}
}

func TestOperationOf(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ method, path, want string }{
		{"POST", "/v1/registrations/resume/verify", "verifyRegistrationResume"},
		{"POST", "/v1/registrations/019b/verify", "verifyRegistrationCode"},
		{"GET", "/v1/me", "getMe"},
		{"PUT", "/v1/me", ""},
		{"GET", "/v1/me/", ""},
		{"GET", "/", ""},
		{"GET", "/latest/meta-data/", ""},
	} {
		if got := operationOf(exchange{method: tt.method, path: tt.path}); got != tt.want {
			t.Errorf("%s %s is %q; want %q", tt.method, tt.path, got, tt.want)
		}
	}
}

func TestParseRules(t *testing.T) {
	t.Parallel()
	const reason = "reason: A reason that is long enough to say something about it"
	for name, tt := range map[string]struct{ yaml, want string }{
		"empty":               {"", ""},
		"ignored everywhere":  {"ignore: [{plugin: 1, name: X, all: true, " + reason + "}]", ""},
		"ignored on one":      {"ignore: [{plugin: 1, name: X, operations: [getMe], " + reason + "}]", ""},
		"no reason":           {"ignore: [{plugin: 1, name: X, all: true}]", "ignored rule 1: want a reason"},
		"a reason of a word":  {"ignore: [{plugin: 1, name: X, all: true, reason: noise}]", "ignored rule 1: want a reason"},
		"no place":            {"ignore: [{plugin: 1, name: X, " + reason + "}]", "want either its operations"},
		"both":                {"ignore: [{plugin: 1, name: X, all: true, operations: [getMe], " + reason + "}]", "want either its operations"},
		"unknown operation":   {"ignore: [{plugin: 1, name: X, operations: [getYou], " + reason + "}]", `no operation "getYou"`},
		"twice":               {"ignore: [{plugin: 1, name: X, all: true, " + reason + "}, {plugin: 1, name: X, all: true, " + reason + "}]", "listed twice"},
		"unknown key":         {"ignore: [{plugin: 1, name: X, everywhere: true, " + reason + "}]", "everywhere"},
		"accepted":            {"accept: [{operation: getMe, status: 400, code: CODE_INVALID, " + reason + "}]", ""},
		"accepted no reason":  {"accept: [{operation: getMe, status: 400, code: CODE_INVALID}]", "want a reason"},
		"accepted 401":        {"accept: [{operation: getMe, status: 401, code: TOKEN_INVALID, " + reason + "}]", "before the handler"},
		"accepted 404":        {"accept: [{operation: getMe, status: 404, code: NOT_FOUND, " + reason + "}]", "before the handler"},
		"accepted 429":        {"accept: [{operation: getMe, status: 429, code: RATE_LIMITED, " + reason + "}]", "before the handler"},
		"variant":             {"ignore: [{plugin: 1, name: X, variant: 1-1, no_evidence: true, all: true, " + reason + "}]", ""},
		"variant, evidence":   {"ignore: [{plugin: 1, name: X, variant: 1-1, all: true, " + reason + "}]", "needs no_evidence"},
		"once":                {"once: [{operation: signOut, " + reason + "}]", ""},
		"once no reason":      {"once: [{operation: signOut}]", "want a reason"},
		"once of nothing":     {"once: [{operation: getYou, " + reason + "}]", `no operation "getYou"`},
		"accepted 503":        {"accept: [{operation: getMe, status: 503, code: UNAVAILABLE, " + reason + "}]", "before the handler"},
		"accepted no caller":  {"accept: [{operation: getMe, status: 403, code: CALLER_NOT_ALLOWED, " + reason + "}]", "before the handler"},
		"accepted no code":    {"accept: [{operation: getMe, status: 400, " + reason + "}]", "before the handler"},
		"accepted of nothing": {"accept: [{operation: getYou, status: 400, code: CODE_INVALID, " + reason + "}]", `no operation "getYou"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := parseRules([]byte(tt.yaml))
			if tt.want == "" && err != nil || tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Errorf("error %v; want %q", err, tt.want)
			}
		})
	}
}

func TestJudge(t *testing.T) {
	t.Parallel()
	alerts, err := parseReport([]byte(`{"site":[{"alerts":[
		{"pluginid":"10021","alertRef":"10021-1","name":"Sniff","riskcode":"1","riskdesc":"Low (Medium)","instances":[
			{"uri":"http://auth1:8080/v1/me","method":"GET"},{"uri":"http://auth1:8080/v1/sessions?x=1","method":"POST"}]},
		{"pluginid":"10049","name":"Info","riskcode":"0","riskdesc":"Informational","instances":[{"uri":"http://auth1:8080/v1/me","method":"GET"}]}]}]}`))
	if err != nil || len(alerts) != 2 {
		t.Fatalf("%d alerts, %v; want the two Low ones", len(alerts), err)
	}
	for name, tt := range map[string]struct {
		ignored      []ignoredAlert
		found, stale int
	}{
		"nothing ignored":  {nil, 2, 0},
		"everywhere":       {[]ignoredAlert{{Plugin: 10021, All: true}}, 0, 0},
		"on one operation": {[]ignoredAlert{{Plugin: 10021, Operations: []string{"getMe"}}}, 1, 0},
		"on both":          {[]ignoredAlert{{Plugin: 10021, Operations: []string{"getMe", "signIn"}}}, 0, 0},
		"its variant":      {[]ignoredAlert{{Plugin: 10021, Variant: "10021-1", All: true}}, 0, 0},
		"another variant":  {[]ignoredAlert{{Plugin: 10021, Variant: "10021-2", All: true}}, 2, 1},
		"stale operation":  {[]ignoredAlert{{Plugin: 10021, Operations: []string{"getMe", "signIn", "signOut"}}}, 0, 1},
		"stale rule":       {[]ignoredAlert{{Plugin: 10021, All: true}, {Plugin: 10049, All: true}}, 0, 1},
	} {
		if found, stale := judge(alerts, tt.ignored); len(found) != tt.found || len(stale) != tt.stale {
			t.Errorf("%s: %d found, %d stale; want %d and %d", name, len(found), len(stale), tt.found, tt.stale)
		}
	}
	// Two checks of a rule in one group, which has the alertRef of the first: the one with evidence stays.
	alerts, err = parseReport([]byte(`{"site":[{"alerts":[{"pluginid":"6","alertRef":"6-5","name":"Path Traversal","riskcode":"3","instances":[
		{"uri":"http://auth1:8080/v1/me","method":"GET","evidence":""},{"uri":"http://auth1:8080/v1/me","method":"GET","evidence":"root:x:0:0"}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	found, stale := judge(alerts, []ignoredAlert{{Plugin: 6, Variant: "6-5", NoEvidence: true, Operations: []string{"getMe"}}})
	if len(found) != 1 || found[0].evidence == "" || len(stale) != 0 {
		t.Errorf("found %+v, stale %q; want the alert with evidence", found, stale)
	}
	for name, raw := range map[string]string{
		"no site":     `{"site":[]}`,
		"no instance": `{"site":[{"alerts":[{"pluginid":"6","name":"X","riskcode":"3","instances":[]}]}]}`,
		"a rule id":   `{"site":[{"alerts":[{"pluginid":"x","name":"X","riskcode":"3","instances":[{}]}]}]}`,
		"a risk":      `{"site":[{"alerts":[{"pluginid":"6","name":"X","riskcode":"High","instances":[{}]}]}]}`,
	} {
		if _, err := parseReport([]byte(raw)); err == nil {
			t.Errorf("a report with a fault (%s) passed", name)
		}
	}
}

func TestReadHAR(t *testing.T) {
	t.Parallel()
	file := t.TempDir() + "/x.har"
	if err := os.WriteFile(file, []byte(`{"log":{"entries":[
		{"request":{"method":"GET","url":"http://auth1:8080/v1/me?a=b"},"response":{"status":401,"content":{"text":"{\"code\":\"TOKEN_INVALID\"}"}}},
		{"request":{"method":"GET","url":"http://auth1:8080/v1/me"},"response":{"status":401,"content":{"encoding":"base64","text":"eyJjb2RlIjoiVE9LRU5fSU5WQUxJRCJ9"}}},
		{"request":{"method":"GET","url":"http://elsewhere/v1/me"},"response":{"status":200,"content":{}}}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readHAR(file)
	if want := (exchange{method: "GET", path: "/v1/me", status: 401, code: "TOKEN_INVALID"}); err != nil || len(got) != 2 || got[0] != want || got[1] != want {
		t.Errorf("%v, %v; want %v twice", got, err, want)
	}
}

// TestCommittedRules reads the file of the scan.
func TestCommittedRules(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("rules.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseRules(raw); err != nil {
		t.Error(err)
	}
}

// TestDocument gives every operation an example, and wants the contract back with nothing lost.
func TestDocument(t *testing.T) {
	t.Parallel()
	contract, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	examples := fakeExamples()
	raw, err := document(contract, examples)
	if err != nil {
		t.Fatal(err)
	}
	var doc obj
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["openapi"] != "3.1.0" {
		t.Errorf("openapi %v", doc["openapi"])
	}
	for id, op := range gen.Operations {
		node, err := at(doc, "paths", op.Path, strings.ToLower(op.Method))
		if err != nil || node["operationId"] != id {
			t.Errorf("%s: %v, %v", id, node["operationId"], err)
			continue
		}
		if examples[id].body == nil {
			continue
		}
		content, err := at(node, "requestBody", "content")
		if err != nil {
			t.Errorf("%s: %v", id, err)
		}
		for media, v := range content {
			if media == formType {
				if mark, err := at(v.(obj), "schema", "properties", "mark"); err != nil || mark["example"] != id {
					t.Errorf("%s: a form with %v, %v", id, mark, err)
				}
				continue
			}
			if v.(obj)["example"].(obj)["mark"] != id {
				t.Errorf("%s: %s has the example %v", id, media, v.(obj)["example"])
			}
		}
	}

	delete(examples, "getMe")
	if _, err := document(contract, examples); err == nil || !strings.Contains(err.Error(), "getMe has no example") {
		t.Errorf("an operation without an example: %v", err)
	}
	examples = fakeExamples()
	examples["revokeMySession"] = example{token: "t"}
	if _, err := document(contract, examples); err == nil || !strings.Contains(err.Error(), "sessionId") {
		t.Errorf("a path parameter without a value: %v", err)
	}
}

// fakeExamples has what document needs, without a stack.
func fakeExamples() map[string]example {
	out := map[string]example{}
	for id, op := range gen.Operations {
		ex := example{token: "token-of-" + id}
		if op.Method != "GET" && !strings.HasPrefix(id, "revoke") && !strings.HasPrefix(id, "signOut") && id != "deleteAccount" && id != "resetAccountMfa" {
			ex.body = obj{"mark": id}
		}
		for _, name := range regexp.MustCompile(`\{([A-Za-z]+)\}`).FindAllStringSubmatch(op.Path, -1) {
			ex.params = map[string]string{name[1]: "019b0000-0000-7000-8000-000000000001"}
		}
		out[id] = ex
	}
	return out
}

// TestExamplesComplete wants an example for each operation of the contract and for no other.
func TestExamplesComplete(t *testing.T) {
	t.Parallel()
	makers := newSeeder(t.Context(), "", "", "").makers()
	for id := range gen.Operations {
		if makers[id] == nil {
			t.Errorf("%s has no example", id)
		}
	}
	if len(makers) != len(gen.Operations) {
		t.Errorf("%d examples for %d operations", len(makers), len(gen.Operations))
	}
}

// TestHeaders wants every operation that needs credentials to get them by its URL, and no other
// path's: a bearer path has the token of its own account.
func TestHeaders(t *testing.T) {
	t.Parallel()
	list := headers(fakeExamples())
	matching := func(url string) map[string]string {
		got := map[string]string{}
		for _, r := range list {
			rule := r.(obj)
			if regexp.MustCompile(rule["url"].(string)).MatchString(url) {
				name := rule["matchString"].(string)
				if name == keyPlaceholder {
					name = idempotencyKey
				}
				if got[name] != "" {
					t.Errorf("%s: two rules for %s", url, name)
				}
				got[name] = rule["replacementString"].(string)
			}
		}
		return got
	}
	for id, op := range gen.Operations {
		got := matching(target + parameterValue(op.Path) + "?a=b")
		if op.IsBearer() {
			owner := strings.TrimPrefix(got["Authorization"], "Bearer token-of-")
			if gen.Operations[owner].Path != op.Path {
				t.Errorf("%s: Authorization %q", id, got["Authorization"])
			}
		} else if got["Authorization"] != "" {
			t.Errorf("%s: a token", id)
		}
		if (got["X-Forwarded-Client-Cert"] != "") != (op.Scope != "") {
			t.Errorf("%s: a workload identity %q", id, got["X-Forwarded-Client-Cert"])
		}
		if (got[idempotencyKey] != "") != op.Idempotent {
			t.Errorf("%s: %s %q", id, idempotencyKey, got[idempotencyKey])
		}
	}
}

// TestPlan marshals and sends nothing anywhere but to the stack.
func TestPlan(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(scanPlan(fakeExamples()))
	if err != nil {
		t.Fatal(err)
	}
	for _, url := range regexp.MustCompile(`https?://[^/"]+`).FindAllString(string(raw), -1) {
		if strings.TrimSuffix(url, ".*") != target {
			t.Errorf("the plan names %s", url)
		}
	}
}

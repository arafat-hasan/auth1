package main

import (
	"encoding/json"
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
	log := `not JSON
{"level":"INFO","msg":"request","method":"GET","route":"/v1/me","status":200}
{"level":"INFO","msg":"request","method":"GET","route":"/v1/me","status":401}
{"level":"INFO","msg":"request","method":"GET","route":"/v1/me","status":429}
{"level":"WARN","msg":"something"}
{"level":"ERROR","msg":"request","method":"GET","route":"/v1/me","status":503,"request_id":"a"}
{"level":"ERROR","msg":"audit write failed","action":"sign_in","error":"syntax error"}
{"level":"ERROR","msg":"audit write failed","action":"sign_in","error":"syntax error"}
`
	if err := os.WriteFile(file, []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readLog(file)
	if err != nil {
		t.Fatal(err)
	}
	want := serverLog{
		requests: map[string]int{"GET /v1/me": 3},
		faults:   map[string]int{"request GET /v1/me": 1, "audit write failed sign_in syntax error": 2},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("readLog = %+v; want %+v", got, want)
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
		"another operation's accepted answer": {func(i []exchange, s map[string]int) ([]exchange, map[string]int) {
			e := &i[of(i, "verifySignInOtp")]
			e.status, e.code = 400, "CODE_INVALID"
			return i, s
		}, "verifySignInOtp (POST /v1/sessions/otp/verify) never succeeded: 400 CODE_INVALID"},
		"never attacked": {func(i []exchange, s map[string]int) ([]exchange, map[string]int) {
			s["PATCH /v1/me"] = 2
			return i, s
		}, "updateMe (PATCH /v1/me) was not attacked by the active scan: auth1 served 2 requests"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			imported, served := tt.change(scanned())
			missing := coverage(imported, served, accepted)
			if tt.want == "" && len(missing) != 0 || tt.want != "" && (len(missing) != 1 || !strings.Contains(missing[0], tt.want)) {
				t.Errorf("missing %q; want %q", missing, tt.want)
			}
		})
	}
	if missing := coverage(nil, nil, nil); len(missing) != len(gen.Operations) {
		t.Errorf("an empty scan misses %d operations; want all %d", len(missing), len(gen.Operations))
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
	if _, err := parseReport([]byte(`{"site":[]}`)); err == nil {
		t.Error("a report without a site passed")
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

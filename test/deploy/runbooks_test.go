package deploy

import (
	"database/sql"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib" // the "pgx" driver
	"go.yaml.in/yaml/v3"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/telemetry"
	"github.com/arafat-hasan/auth1/internal/testing/pgtest"
)

const (
	repoRoot    = "../.."
	runbooksDir = repoRoot + "/docs/runbooks"
	// runbookIndex lists the runbooks and holds what they share.
	runbookIndex = "README.md"
)

// runbookSections are the headings that every runbook has, in this order.
var runbookSections = []string{"What it means", "Confirm", "Act", "Verify", "Roll back", "Escalate"}

func TestMain(m *testing.M) { pgtest.Main(m) }

// readFile returns the file at path.
func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path) //nolint:gosec // a file of the repository
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// runbooks returns the text of every file in docs/runbooks, the index included, by name.
func runbooks(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(runbooksDir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range entries {
		out[e.Name()] = readFile(t, filepath.Join(runbooksDir, e.Name()))
	}
	return out
}

// TestAlertRunbooksExist: the file that an alert names is there.
func TestAlertRunbooksExist(t *testing.T) {
	t.Parallel()
	for _, r := range rules(t, "alerts.rules.yaml") {
		if _, err := os.Stat(filepath.Join(repoRoot, r.Annotations["runbook"])); err != nil {
			t.Errorf("%s: %v", r.Alert, err)
		}
	}
}

// TestRunbooksMatchDesign: docs/runbooks holds the runbooks named in TDD-08 §6 and the index, which
// links each of them, and nothing else. Each names the alerts that link to it.
func TestRunbooksMatchDesign(t *testing.T) {
	t.Parallel()
	got := runbooks(t)
	want := append(names("\\(`([a-z-]+\\.md)`\\)", section(t, "## 6. ")), runbookIndex)
	slices.Sort(want)
	if have := slices.Sorted(maps.Keys(got)); !slices.Equal(have, want) {
		t.Errorf("docs/runbooks holds\n%v\nTDD-08 §6 names\n%v", have, want)
	}
	for _, name := range want {
		if name != runbookIndex && !strings.Contains(got[runbookIndex], "]("+name+")") {
			t.Errorf("the index does not link %s", name)
		}
	}
	for _, r := range rules(t, "alerts.rules.yaml") {
		if name := filepath.Base(r.Annotations["runbook"]); !strings.Contains(got[name], "`"+r.Alert+"`") {
			t.Errorf("%s does not name its alert %s", name, r.Alert)
		}
	}
}

// TestRunbookSections: every runbook has the shared sections, in order, each with text.
func TestRunbookSections(t *testing.T) {
	t.Parallel()
	for name, text := range runbooks(t) {
		if name == runbookIndex {
			continue
		}
		var got []string
		for _, part := range strings.Split(text, "\n## ")[1:] {
			title, body, _ := strings.Cut(part, "\n")
			got = append(got, title)
			if strings.TrimSpace(body) == "" {
				t.Errorf("%s: %q is empty", name, title)
			}
		}
		if !slices.Equal(got, runbookSections) {
			t.Errorf("%s has the sections %q; want %q", name, got, runbookSections)
		}
	}
}

// anchors returns the fragments of text's headings, as GitHub makes them.
func anchors(text string) map[string]bool {
	out := map[string]bool{}
	for _, h := range regexp.MustCompile(`(?m)^#+ (.+)$`).FindAllStringSubmatch(withoutCode(text), -1) {
		s := regexp.MustCompile(`[^\p{L}\p{N}_ -]`).ReplaceAllString(strings.ToLower(h[1]), "")
		out[strings.ReplaceAll(s, " ", "-")] = true
	}
	return out
}

// codeBlock matches a fenced block: its indentation, language and text. TestRunbookFences holds every
// fence to it.
var codeBlock = regexp.MustCompile("(?ms)^( *)```([a-z]*)\n(.*?)^ *```$")

func withoutCode(text string) string { return codeBlock.ReplaceAllString(text, "") }

// TestRunbookFences: codeBlock matches every fenced block, each with a language, so that no other test
// passes over one.
func TestRunbookFences(t *testing.T) {
	t.Parallel()
	for name, text := range runbooks(t) {
		blocks := codeBlock.FindAllStringSubmatch(text, -1)
		for _, m := range blocks {
			if m[2] == "" {
				t.Errorf("%s: a block without a language:\n%s", name, m[3])
			}
		}
		if fences := strings.Count(text, "```"); fences != 2*len(blocks) {
			t.Errorf("%s has %d fences and %d blocks: one is not closed, or has more than a language after it", name, fences, len(blocks))
		}
	}
}

// TestRunbookLinks: relative links resolve, to a file and to a heading in it.
func TestRunbookLinks(t *testing.T) {
	t.Parallel()
	for name, text := range runbooks(t) {
		for _, link := range names(`\]\(([^)\s]+)\)`, withoutCode(text)) {
			if strings.Contains(link, "://") {
				continue
			}
			file, fragment, _ := strings.Cut(link, "#")
			target := filepath.Join(runbooksDir, name)
			if file != "" {
				target = filepath.Join(runbooksDir, file)
			}
			info, err := os.Stat(target)
			if err != nil {
				t.Errorf("%s: link %s: %v", name, link, err)
				continue
			}
			if fragment != "" && (info.IsDir() || !anchors(readFile(t, target))[fragment]) {
				t.Errorf("%s: link %s: no such heading", name, link)
			}
		}
	}
}

// TestRunbookMetrics: a name that starts with auth1_ is a metric of the catalogue, or one of the
// database names below, and one that starts with auth1: is a recorded series.
// scripts/check-alerts.sh parses the PromQL.
func TestRunbookMetrics(t *testing.T) {
	t.Parallel()
	known := append(telemetry.InstrumentNames(), "auth1_app", "auth1_migrator")
	for _, r := range rules(t, "recording.rules.yaml") {
		known = append(known, r.Record)
	}
	for name, text := range runbooks(t) {
		for _, m := range names(`\b(auth1[_:][a-z0-9_:]*[a-z0-9])`, text) {
			base := regexp.MustCompile(`_(bucket|count|sum)$`).ReplaceAllString(m, "")
			if !slices.Contains(known, m) && !slices.Contains(known, base) {
				t.Errorf("%s names %s, which nothing exposes", name, m)
			}
		}
	}
}

// goFiles calls f with the path of each Go file of the binary, its tests left out.
func goFiles(t *testing.T, f func(path string)) {
	t.Helper()
	for _, dir := range []string{"cmd", "internal"} {
		if err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(path string, _ fs.DirEntry, err error) error {
			if err == nil && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				f(path)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// code returns the Go code of the binary, its tests left out.
func code(t *testing.T) string {
	t.Helper()
	var code strings.Builder
	goFiles(t, func(path string) { code.WriteString(readFile(t, path)) })
	return code.String()
}

// logMessages returns a pattern for each message that the Go code of the binary logs: the message
// argument of a call of a slog method, or what is assigned to a variable msg. A part that is not a literal is a group that matches anything.
func logMessages(t *testing.T) []*regexp.Regexp {
	t.Helper()
	argument := map[string]int{"Debug": 0, "Info": 0, "Warn": 0, "Error": 0, "DebugContext": 1, "InfoContext": 1,
		"WarnContext": 1, "ErrorContext": 1, "Log": 2, "LogAttrs": 2}
	var pattern func(e ast.Expr) (p string, literal bool)
	pattern = func(e ast.Expr) (string, bool) {
		switch e := e.(type) {
		case *ast.BasicLit:
			if s, err := strconv.Unquote(e.Value); err == nil && e.Kind == token.STRING {
				return regexp.QuoteMeta(s), true
			}
		case *ast.BinaryExpr:
			x, okX := pattern(e.X)
			y, okY := pattern(e.Y)
			return x + y, okX || okY
		}
		return "(.+)", false
	}
	var out []*regexp.Regexp
	goFiles(t, func(path string) {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.AssignStmt: // msg := "…", which is logged further on
				if id, ok := n.Lhs[0].(*ast.Ident); ok && id.Name == "msg" && len(n.Rhs) == 1 {
					if p, literal := pattern(n.Rhs[0]); literal {
						out = append(out, regexp.MustCompile("^"+p+"$"))
					}
				}
			case *ast.CallExpr:
				sel, ok := n.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if i, ok := argument[sel.Sel.Name]; ok && len(n.Args) > i {
					if p, literal := pattern(n.Args[i]); literal {
						out = append(out, regexp.MustCompile("^"+p+"$"))
					}
				}
			}
			return true
		})
	})
	if len(out) == 0 {
		t.Fatal("no log message was found")
	}
	return out
}

// TestRunbookLogMessages: a log message quoted as "msg":"…" is one that the code logs, and each
// alternative of a pattern that a runbook searches the logs for finds one.
func TestRunbookLogMessages(t *testing.T) {
	t.Parallel()
	src, logged := code(t), logMessages(t)
	written := func(msg string) bool {
		return slices.ContainsFunc(logged, func(re *regexp.Regexp) bool {
			m := re.FindStringSubmatch(msg)
			// What stands for a variable is a string that the code holds.
			return m != nil && !slices.ContainsFunc(m[1:], func(part string) bool { return !strings.Contains(src, `"`+part+`"`) })
		})
	}
	quoted := map[string]bool{}
	texts := runbooks(t)
	for name, text := range texts {
		for _, msg := range names(`"msg":"([^"]+)"`, text) {
			quoted[msg] = true
			if !written(msg) {
				t.Errorf("%s quotes the log message %q, which nothing logs", name, msg)
			}
		}
	}
	group := regexp.MustCompile(`^(.*)\(([^()]*)\)(.*)$`)
	for name, text := range texts {
		for _, search := range names(`(?m)kubectl logs [^\n]*?\| grep -E '([^'"]+)'`, text) {
			alternatives := strings.Split(search, "|")
			if m := group.FindStringSubmatch(search); m != nil {
				before, after := m[1], m[3]
				first := strings.LastIndex(before, "|") + 1
				last, rest, more := strings.Cut(after, "|")
				alternatives = nil
				for _, word := range strings.Split(m[2], "|") {
					alternatives = append(alternatives, before[first:]+word+last)
				}
				if first > 0 {
					alternatives = append(alternatives, strings.Split(before[:first-1], "|")...)
				}
				if more {
					alternatives = append(alternatives, strings.Split(rest, "|")...)
				}
			}
			for _, a := range alternatives {
				found := written(a) || slices.ContainsFunc(logged, func(re *regexp.Regexp) bool { return strings.Contains(re.String(), regexp.QuoteMeta(a)) })
				for msg := range quoted {
					found = found || strings.Contains(msg, a)
				}
				if !found {
					t.Errorf("%s searches the logs for %q, which no message has", name, a)
				}
			}
		}
	}
}

// configKeys returns the dotted paths of the keys in n, a mapping, under prefix.
func configKeys(n *yaml.Node, prefix string, out map[string]bool) {
	if n.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		path := prefix + n.Content[i].Value
		out[path] = true
		configKeys(n.Content[i+1], path+".", out)
	}
}

// TestRunbookConfigKeys: `a.b` in code is a configuration key, a column, a name that the code holds, such
// as an audit action, or a file.
func TestRunbookConfigKeys(t *testing.T) {
	t.Parallel()
	var doc yaml.Node
	readYAML(t, repoRoot+"/config.example.yaml", &doc)
	known := map[string]bool{}
	configKeys(doc.Content[0], "", known)
	src := code(t)
	files, err := filepath.Glob(repoRoot + "/migrations/*.up.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("no migrations (%v)", err)
	}
	var schema strings.Builder
	for _, f := range files {
		schema.WriteString(readFile(t, f))
	}
	for _, m := range regexp.MustCompile(`(?ms)^CREATE TABLE ([a-z_]+) \((.*?)^\)`).FindAllStringSubmatch(schema.String(), -1) {
		for _, column := range names(`(?m)^    ([a-z_]+) `, m[2]) {
			known[m[1]+"."+column] = true
		}
	}
	for name, text := range runbooks(t) {
		for _, key := range names("`([a-z0-9_]+(?:\\.[a-z0-9_]+)+)`", withoutCode(text)) {
			if !known[key] && !strings.Contains(src, `"`+key+`"`) && !regexp.MustCompile(`\.(md|ya?ml|txt|pem|key|sql|signal)$`).MatchString(key) {
				t.Errorf("%s names %s, which is no configuration key, column or name in the code", name, key)
			}
		}
	}
}

// auth1Command matches a use of the binary in a code block or in inline code: by its path, at the start
// of a line, through the index's operator_job function or through "compose run". Its groups are the
// subcommands and the rest of the command.
var auth1Command = regexp.MustCompile("(?m)(?:^ *(?:auth1|operator_job)|/auth1|\\brun [^\n]*\\bauth1)((?: [a-z][a-z-]*)+)((?: [^`|&;\n]*)?)")

// placeholders are what the test puts in place of what the reader fills in.
var placeholders = strings.NewReplacer(`"$OPERATOR"`, "tester", "<account id>", "0198c0de-0000-7000-8000-000000000001",
	"<row id>", "0198c0de-0000-7000-8000-000000000002", "<kid>", "a-kid", "<new kid>", "a-kid", "<active id>", "2")

// TestRunbookCommands: every auth1 command that a runbook gives exists, with its flags. One in a code
// block is also run, with a configuration that does not exist: it must get as far as reading it, past
// the checks of its flags and arguments.
func TestRunbookCommands(t *testing.T) {
	t.Parallel()
	bin := filepath.Join(t.TempDir(), "auth1")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, repoRoot+"/cmd/auth1").CombinedOutput(); err != nil { //nolint:gosec // fixed arguments
		t.Fatalf("go build: %v\n%s", err, out)
	}
	run := func(args ...string) string {
		out, err := exec.CommandContext(t.Context(), bin, args...).CombinedOutput() //nolint:gosec // the binary just built
		if exit := (*exec.ExitError)(nil); err != nil && !errors.As(err, &exit) {
			t.Fatal(err)
		}
		return string(out)
	}
	help := map[string]string{}
	helpOf := func(path string) string {
		if _, ok := help[path]; !ok {
			help[path] = run(append(strings.Fields(path), "--help")...)
		}
		return help[path]
	}
	absent := filepath.Join(t.TempDir(), "absent.yaml")
	check := func(name, code string, whole bool) (checked int) {
		for _, m := range auth1Command.FindAllStringSubmatch(code, -1) {
			path, rest := strings.TrimSpace(m[1]), m[2]
			if usage := regexp.MustCompile(`(?m)^Usage:\n  auth1 ` + path + `( |$)`); !usage.MatchString(helpOf(path)) {
				t.Errorf("%s: no command %q", name, "auth1 "+path)
				continue
			}
			checked++
			for _, flag := range names(`(?:^|\s)(--[a-z][a-z-]*)`, rest) {
				if !regexp.MustCompile(`(?m)^ +(?:-[a-zA-Z], )?` + flag + `(?:\s|$)`).MatchString(helpOf(path)) {
					t.Errorf("%s: auth1 %s has no flag %s", name, path, flag)
				}
			}
			if !whole {
				continue
			}
			args := strings.Fields(path + placeholders.Replace(rest))
			for i, a := range args {
				if a == "--config" && i+1 < len(args) {
					args[i+1] = absent
				} else if strings.HasPrefix(a, "--config=") {
					args[i] = "--config=" + absent
				}
			}
			if out := run(args...); !strings.Contains(out, "read configuration: open "+absent) {
				t.Errorf("%s: auth1 %s%s is refused before it reads its configuration:\n%s", name, path, rest, out)
			}
		}
		return checked
	}
	blocks := 0
	for name, text := range runbooks(t) {
		for _, m := range codeBlock.FindAllStringSubmatch(text, -1) {
			blocks += check(name, strings.ReplaceAll(m[3], "\\\n", " "), true)
		}
		for _, span := range regexp.MustCompile("`([^`\n]+)`").FindAllStringSubmatch(withoutCode(text), -1) {
			check(name, span[1], false)
		}
	}
	if blocks == 0 {
		t.Error("no auth1 command was found in a code block")
	}
}

// TestRunbookKubernetesNames: the Deployments, Secrets and ConfigMaps that commands name are those of
// deploy/k8s, a container is auth1 or the psql pod's, and a configuration is where the Deployment or
// the local stack mounts it.
func TestRunbookKubernetesNames(t *testing.T) {
	t.Parallel()
	known := map[string]bool{"container/auth1": true, "container/psql": true}
	for _, o := range load(t) {
		known[strings.ToLower(o.Kind)+"/"+o.Metadata.Name] = true
	}
	configs := readFile(t, repoRoot+"/deploy/k8s/deployment.yaml") + readFile(t, repoRoot+"/deploy/compose/compose.yaml")
	checked := 0
	for name, text := range runbooks(t) {
		for _, block := range codeBlock.FindAllStringSubmatch(text, -1) {
			var used []string
			for _, m := range regexp.MustCompile(`\b(deployment|secret|configmap)[ /]([a-z0-9-]+)`).FindAllStringSubmatch(block[3], -1) {
				used = append(used, m[1]+"/"+m[2])
			}
			for _, secret := range names(`secretKeyRef: \{ name: ([a-z0-9-]+)`, block[3]) {
				used = append(used, "secret/"+secret)
			}
			for _, container := range names(`kubectl [^\n]* -c ([a-z0-9-]+)`, block[3]) {
				used = append(used, "container/"+container)
			}
			for _, u := range used {
				checked++
				if !known[u] {
					t.Errorf("%s names %s, which deploy/k8s has not", name, u)
				}
			}
			for _, path := range names(`--config[= ](\S+)`, block[3]) {
				if !strings.Contains(configs, path) {
					t.Errorf("%s names the configuration %s, which nothing mounts", name, path)
				}
			}
		}
	}
	if checked == 0 {
		t.Error("no name was found")
	}
}

// kubectlStub answers as kubectl does to the index's operator_job, by the variables of a case.
const kubectlStub = `#!/bin/sh
case "$1 $2" in
"delete job") exit "${DELETE:-0}" ;;
"get deployment") [ -z "$ABSENT" ] || exit 1
  echo '{"spec":{"template":{"spec":{"containers":[{"name":"auth1","ports":[]},{"name":"proxy"}]}}}}' ;;
"create -f") [ -z "$EXISTS" ] || exit 1
  cat >"$CREATED" ;;
"logs --follow") echo "the output" ;;
"get pods") printf '%s' "$STATE" ;;
*) echo "unexpected: $*" >&2; exit 2 ;;
esac
`

// TestOperatorJob runs the index's operator_job in bash against a stub of kubectl: it returns the
// command's exit code, and says that a command succeeded only if this one ran and did.
func TestOperatorJob(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(err)
		}
	}
	function := regexp.MustCompile(`(?ms)^operator_job\(\) \{\n.*?^\}\n`).FindString(runbooks(t)[runbookIndex])
	if function == "" {
		t.Fatal("the index has no operator_job")
	}
	for _, c := range []struct {
		name, env string
		code      int
		created   bool
		says      string
	}{
		{"succeeds", "STATE=Succeeded 0", 0, true, "exit code 0"},
		{"fails", "STATE=Failed 1", 1, true, "exit code 1"},
		{"evicted", "STATE=Failed ", 1, true, "FAILED"},
		{"pod gone", "STATE=", 1, true, "FAILED"},
		{"old job stays", "DELETE=1", 1, false, ""},
		{"no deployment", "ABSENT=1", 1, false, ""},
		{"job exists", "EXISTS=1", 1, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			created := filepath.Join(dir, "created.json")
			if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(kubectlStub), 0o700); err != nil { //nolint:gosec // it is run
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), "bash", "-c", function+`operator_job keys force-activate --actor="A B" -- -kid`) //nolint:gosec // the repository's own function
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "CREATED="+created, c.env)
			out, err := cmd.CombinedOutput()
			if exit := (*exec.ExitError)(nil); err != nil && !errors.As(err, &exit) {
				t.Fatal(err)
			}
			if got := cmd.ProcessState.ExitCode(); got != c.code || !strings.Contains(string(out), c.says) {
				t.Errorf("returned %d, want %d and %q:\n%s", got, c.code, c.says, out)
			}
			if c.code != 0 && strings.Contains(string(out), "exit code 0") {
				t.Errorf("a failure says that it succeeded:\n%s", out)
			}
			raw, err := os.ReadFile(created) //nolint:gosec // the stub's file
			if (err == nil) != c.created {
				t.Fatalf("created a Job: %t, want %t", err == nil, c.created)
			}
			if c.created {
				var job object
				if err := yaml.Unmarshal(raw, &job); err != nil {
					t.Fatal(err)
				}
				pods := job.Spec.Template.Spec.Containers
				if want := []string{"keys", "force-activate", "--actor=A B", "--", "-kid"}; len(pods) != 1 || !slices.Equal(pods[0].Args, want) {
					t.Errorf("the Job runs %+v, want one container with the arguments %q", pods, want)
				}
			}
		})
	}
}

// queryReadOnly runs query, one statement, in a read-only transaction on dsn.
func queryReadOnly(t *testing.T, dsn, query string) error {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(t.Context(), query)
	return err
}

// TestRunbookQueryValues: an audit action that a query compares with is one that the code writes, and
// the class of the job locks is the leader's. Else the query runs, and finds nothing.
func TestRunbookQueryValues(t *testing.T) {
	t.Parallel()
	actions := names(`\b(?:[aA]udit|Action)[A-Z]\w*\s*= "([a-z0-9_.]+)"`, code(t))
	class := strconv.Itoa(int(postgres.JobLockClass))
	checked := 0
	for name, text := range runbooks(t) {
		for _, m := range codeBlock.FindAllStringSubmatch(text, -1) {
			if m[2] != "sql" {
				continue
			}
			for _, compared := range names(`\baction\s*(?:=|IN|NOT IN)\s*('[^']*'|\([^)]*\))`, m[3]) {
				for _, action := range names(`'([^']*)'`, compared) {
					checked++
					if !slices.Contains(actions, action) {
						t.Errorf("%s: a query looks for the audit action %s, which nothing writes", name, action)
					}
				}
			}
			for _, c := range names(`\bclassid = (\d+)`, m[3]) {
				if c != class {
					t.Errorf("%s: a query looks for the lock class %s, not %s", name, c, class)
				}
			}
		}
	}
	if checked == 0 {
		t.Error("no audit action was found")
	}
}

// TestRunbookQueries: every SQL block names its role in its first line, "-- role: <name>", and runs
// as that role in a read-only transaction on the migrated schema.
func TestRunbookQueries(t *testing.T) {
	t.Parallel()
	roles := []string{pgtest.App, pgtest.Migrator}
	dsn := pgtest.DSN(t)
	checked := 0
	for name, text := range runbooks(t) {
		for _, m := range codeBlock.FindAllStringSubmatch(text, -1) {
			if m[2] != "sql" {
				continue
			}
			first, _, _ := strings.Cut(strings.TrimSpace(m[3]), "\n")
			role := strings.TrimPrefix(first, "-- role: ")
			if !slices.Contains(roles, role) {
				t.Errorf("%s: a query without a role in its first line: %s", name, first)
				continue
			}
			if err := queryReadOnly(t, pgtest.As(t, dsn, role), m[3]); err != nil {
				t.Errorf("%s: %v\n%s", name, err, m[3])
			}
			checked++
		}
	}
	if checked == 0 {
		t.Error("no query was found")
	}
}

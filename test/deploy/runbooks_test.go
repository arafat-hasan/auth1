package deploy

import (
	"database/sql"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib" // the "pgx" driver
	"go.yaml.in/yaml/v3"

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

// codeBlock matches a fenced block: its indentation, language and text.
var codeBlock = regexp.MustCompile("(?ms)^( *)```([a-z]*)\n(.*?)^ *```$")

func withoutCode(text string) string { return codeBlock.ReplaceAllString(text, "") }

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
// database names below.
func TestRunbookMetrics(t *testing.T) {
	t.Parallel()
	known := append(telemetry.InstrumentNames(), "auth1_app", "auth1_migrator")
	for name, text := range runbooks(t) {
		for _, m := range names(`\b(auth1_[a-z0-9_]+)`, text) {
			base := regexp.MustCompile(`_(bucket|count|sum)$`).ReplaceAllString(m, "")
			if !slices.Contains(known, m) && !slices.Contains(known, base) {
				t.Errorf("%s names %s, which nothing exposes", name, m)
			}
		}
	}
}

// builtMessages are the log messages that the code puts together, and a part of each that it holds.
var builtMessages = map[string]string{
	"claim deliveries":        `"claim "`,
	"claim events":            `"claim "`,
	"read delivery backlog":   `" backlog"`,
	"read event backlog":      `" backlog"`,
	"record delivery outcome": `" outcome"`,
	"record event outcome":    `" outcome"`,
}

// code returns the Go code of the binary, its tests left out.
func code(t *testing.T) string {
	t.Helper()
	var code strings.Builder
	for _, dir := range []string{"cmd", "internal"} {
		if err := filepath.WalkDir(filepath.Join(repoRoot, dir), func(path string, _ fs.DirEntry, err error) error {
			if err == nil && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				code.WriteString(readFile(t, path))
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	return code.String()
}

// TestRunbookLogMessages: a log message quoted as "msg":"…" is one that the code writes.
func TestRunbookLogMessages(t *testing.T) {
	t.Parallel()
	src := code(t)
	for name, text := range runbooks(t) {
		for _, msg := range names(`"msg":"([^"]+)"`, text) {
			literal, ok := builtMessages[msg]
			if !ok {
				literal = `"` + msg + `"`
			}
			if !strings.Contains(src, literal) {
				t.Errorf("%s quotes the log message %q, which nothing writes", name, msg)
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
	schema := readFile(t, repoRoot+"/migrations/000001_init.up.sql")
	for _, m := range regexp.MustCompile(`(?ms)^CREATE TABLE ([a-z_]+) \((.*?)^\)`).FindAllStringSubmatch(schema, -1) {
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

// auth1Command matches a use of the binary in a code block or in inline code, by itself or through the
// index's operator_job function: its subcommands and the rest of the command.
var auth1Command = regexp.MustCompile("(?m)(?:^|[\\s`/])(?:auth1|operator_job)((?: [a-z][a-z-]*)+)((?: [^`|&;\n]*)?)")

// TestRunbookCommands: every auth1 command that a runbook gives exists, with its flags.
func TestRunbookCommands(t *testing.T) {
	t.Parallel()
	bin := filepath.Join(t.TempDir(), "auth1")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, repoRoot+"/cmd/auth1").CombinedOutput(); err != nil { //nolint:gosec // fixed arguments
		t.Fatalf("go build: %v\n%s", err, out)
	}
	help := map[string]string{}
	helpOf := func(path string) string {
		if _, ok := help[path]; !ok {
			out, _ := exec.CommandContext(t.Context(), bin, append(strings.Fields(path), "--help")...).CombinedOutput() //nolint:gosec // the binary just built
			help[path] = string(out)
		}
		return help[path]
	}
	checked := 0
	for name, text := range runbooks(t) {
		var code []string
		for _, m := range codeBlock.FindAllStringSubmatch(text, -1) {
			code = append(code, strings.ReplaceAll(m[3], "\\\n", " "))
		}
		for _, span := range regexp.MustCompile("`([^`\n]+)`").FindAllStringSubmatch(withoutCode(text), -1) {
			code = append(code, span[1])
		}
		for _, c := range code {
			for _, m := range auth1Command.FindAllStringSubmatch(c, -1) {
				path := strings.TrimSpace(m[1])
				if usage := regexp.MustCompile(`(?m)^Usage:\n  auth1 ` + path + `( |$)`); !usage.MatchString(helpOf(path)) {
					t.Errorf("%s: no command %q", name, "auth1 "+path)
					continue
				}
				checked++
				for _, flag := range names(`(?:^|\s)(--[a-z][a-z-]*)`, m[2]) {
					if !regexp.MustCompile(flag + `\b`).MatchString(helpOf(path)) {
						t.Errorf("%s: auth1 %s has no flag %s", name, path, flag)
					}
				}
			}
		}
	}
	if checked == 0 {
		t.Error("no auth1 command was found")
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

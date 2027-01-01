package security

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const (
	repoRoot  = "../.."
	docs      = repoRoot + "/docs/security"
	checklist = "asvs-5.0-level-2.md"
	threats   = "threat-model-review.md"
	index     = "README.md"
	inventory = "inventories.md"
	sddFile   = repoRoot + "/docs/design.md"
)

// The statuses of a requirement.
const (
	met           = "Met"
	notMet        = "Not met"
	notApplicable = "Not applicable"
	duty          = "Duty"
)

var statuses = []string{met, notMet, notApplicable, duty}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a file of this repository
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// tableRows returns the cells of each table row of a document whose first cell matches first.
func tableRows(doc string, first *regexp.Regexp) [][]string {
	var out [][]string
	for line := range strings.Lines(doc) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") || !strings.HasSuffix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), " | ")
		for i := range cells {
			cells[i] = strings.TrimSpace(cells[i])
		}
		if first.MatchString(cells[0]) {
			out = append(out, cells)
		}
	}
	return out
}

var (
	idPattern    = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	link         = regexp.MustCompile("\\[`?([^\\]`]+)`?\\]\\(([^)]+)\\)")
	issueLink    = regexp.MustCompile(`\[#(\d+)\]\(https://github\.com/arafat-hasan/auth1/issues/(\d+)\)`)
	caseRef      = regexp.MustCompile(`\bT-(\d+)\b`)
	testName     = regexp.MustCompile(`^(Test|Fuzz)\w+$`)
	caseRow      = regexp.MustCompile(`(?m)^\| T-(\d+) \|`)
	threatLetter = regexp.MustCompile(` \([STRIDE](, [STRIDE])*\)$`)
)

// checklistProblems says what is wrong with the form of a checklist for the requirements given,
// each "<id> <level>".
func checklistProblems(requirements []string, doc string) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	level, seen := map[string]string{}, map[string]bool{}
	for _, r := range requirements {
		id, l, _ := strings.Cut(r, " ")
		level[id] = l
	}
	for _, row := range tableRows(doc, idPattern) {
		id := row[0]
		if len(row) != 5 {
			add("%s has %d cells; want 5", id, len(row))
			continue
		}
		switch {
		case level[id] == "":
			add("%s is no requirement of Level 1 or 2", id)
		case seen[id]:
			add("%s is there twice", id)
		case row[1] != level[id]:
			add("%s is at Level %s, not %s", id, level[id], row[1])
		}
		seen[id] = true
		if row[2] == "" {
			add("%s has no description", id)
		}
		status, evidence := row[3], row[4]
		switch status {
		case met:
			if !hasEvidence(evidence) {
				add("%s is met without a file, a test or a case", id)
			}
		case notMet:
			if !issueLink.MatchString(evidence) {
				add("%s is not met without an issue", id)
			}
		case notApplicable, duty:
		default:
			add("%s has the status %q", id, status)
		}
		// What is left without its links is the reason, which every status but "met" needs.
		if status != met && len(strings.Fields(link.ReplaceAllString(evidence, ""))) < 2 {
			add("%s has no reason", id)
		}
	}
	for _, r := range requirements {
		if id, _, _ := strings.Cut(r, " "); !seen[id] {
			add("%s is missing", id)
		}
	}
	return problems
}

// hasEvidence reports whether s links a file of the repository or names an acceptance case.
func hasEvidence(s string) bool {
	for _, m := range link.FindAllStringSubmatch(s, -1) {
		if !strings.Contains(m[2], "://") {
			return true
		}
	}
	return caseRef.MatchString(s)
}

// referenceProblems checks what a document in dir names: each linked file exists, a link named
// after a test goes to a file with that test, an issue's link goes to its own number, and each T-n
// is a case of the SDD.
func referenceProblems(dir, doc, sdd string) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	cases := map[string]bool{}
	for _, m := range caseRow.FindAllStringSubmatch(sdd, -1) {
		cases[m[1]] = true
	}
	for _, m := range caseRef.FindAllStringSubmatch(doc, -1) {
		if !cases[m[1]] {
			add("T-%s is no case of SDD §15", m[1])
		}
	}
	for _, m := range link.FindAllStringSubmatch(doc, -1) {
		text, to := m[1], m[2]
		if strings.HasPrefix(text, "#") {
			if im := issueLink.FindStringSubmatch(m[0]); im == nil || im[1] != im[2] {
				add("%s does not go to that issue", m[0])
			}
			continue
		}
		if strings.Contains(to, "://") {
			continue
		}
		path, _, _ := strings.Cut(to, "#")
		if path == "" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, path)) //nolint:gosec // a file of this repository, linked by a document of it
		switch {
		case errors.Is(err, fs.ErrNotExist):
			add("%s does not exist", to)
		case testName.MatchString(text) && !strings.Contains(string(b), "\nfunc "+text+"("):
			add("%s has no %s", to, text)
		}
	}
	return problems
}

func TestChecklist(t *testing.T) {
	t.Parallel()
	requirements := strings.Split(strings.TrimSpace(readFile(t, "asvs-5.0.0.txt")), "\n")
	if len(requirements) != 253 {
		t.Fatalf("%d requirements; ASVS 5.0.0 has 70 of Level 1 and 183 of Level 2", len(requirements))
	}
	for _, p := range checklistProblems(requirements, readFile(t, filepath.Join(docs, checklist))) {
		t.Error(p)
	}
}

// TestCounts: the index's table counts the checklist's rows by level and status.
func TestCounts(t *testing.T) {
	t.Parallel()
	count := map[string]int{}
	for _, row := range tableRows(readFile(t, filepath.Join(docs, checklist)), idPattern) {
		count[row[3]+" "+row[1]]++
	}
	rows := tableRows(readFile(t, filepath.Join(docs, index)), regexp.MustCompile(`^(Met|Not met|Not applicable|Duty)$`))
	if len(rows) != len(statuses) {
		t.Fatalf("the index counts %d statuses; want %d", len(rows), len(statuses))
	}
	for _, row := range rows {
		one, two := count[row[0]+" 1"], count[row[0]+" 2"]
		if want := []string{row[0], strconv.Itoa(one), strconv.Itoa(two), strconv.Itoa(one + two)}; !slices.Equal(row, want) {
			t.Errorf("the index has %v; want %v", row, want)
		}
	}
}

// TestThreats: the review has every threat of SDD §12, in its order, each with code and a test.
func TestThreats(t *testing.T) {
	t.Parallel()
	_, section, ok := strings.Cut(readFile(t, sddFile), "\n## 12. Threat model\n")
	if !ok {
		t.Fatal("the SDD has no §12")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	var want []string
	for _, row := range tableRows(section, threatLetter) {
		want = append(want, threatLetter.ReplaceAllString(row[0], ""))
	}
	if len(want) == 0 {
		t.Fatal("no threats found in SDD §12")
	}
	var got []string
	for _, row := range tableRows(readFile(t, filepath.Join(docs, threats)), regexp.MustCompile(`^[A-Z]`)) {
		if row[0] == "Threat" {
			continue
		}
		got = append(got, row[0])
		if len(row) != 4 || !hasEvidence(row[1]) || !hasEvidence(row[2]) {
			t.Errorf("%s: want a mitigation with its code, the tests that hold it, and what was found", row[0])
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("threats %q; want %q", got, want)
	}
}

func TestReferences(t *testing.T) {
	t.Parallel()
	sdd := readFile(t, sddFile)
	for _, name := range []string{index, checklist, threats, inventory} {
		for _, p := range referenceProblems(docs, readFile(t, filepath.Join(docs, name)), sdd) {
			t.Errorf("%s: %s", name, p)
		}
	}
}

var (
	createTable = regexp.MustCompile(`(?ms)^CREATE TABLE (\w+) \((.*?)^\)`)
	byteColumn  = regexp.MustCompile(`(?m)^\s+(\w+)\s+bytea\b`)
	addedBytes  = regexp.MustCompile(`(?m)^ALTER TABLE (\w+)[^;]*?(?:ADD COLUMN|ALTER COLUMN) (\w+) (?:TYPE )?bytea\b`)
)

// stored returns each table of the schema, and each binary column as "table.column": what is encrypted or
// hashed is binary.
func stored(schema string) []string {
	var out []string
	for _, m := range createTable.FindAllStringSubmatch(schema, -1) {
		out = append(out, m[1])
		for _, c := range byteColumn.FindAllStringSubmatch(m[2], -1) {
			out = append(out, m[1]+"."+c[1])
		}
	}
	for _, m := range addedBytes.FindAllStringSubmatch(schema, -1) {
		out = append(out, m[1]+"."+m[2])
	}
	return out
}

// fileKeys returns the path of each configuration key that names a file, without list positions.
func fileKeys(prefix string, v any) []string {
	var out []string
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			p := strings.TrimPrefix(prefix+"."+k, ".")
			if strings.HasSuffix(k, "_file") {
				out = append(out, p)
			}
			out = append(out, fileKeys(p, child)...)
		}
	case []any:
		for _, child := range v {
			out = append(out, fileKeys(prefix, child)...)
		}
	}
	return out
}

// TestInventories: the inventories name every table and binary column of the schema, and every file the
// configuration names, so that a new one gets its level, its period and its rules.
func TestInventories(t *testing.T) {
	t.Parallel()
	migrations, err := filepath.Glob(repoRoot + "/migrations/*.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	var schema strings.Builder
	for _, m := range migrations {
		schema.WriteString(readFile(t, m))
	}
	var example map[string]any
	if err := yaml.Unmarshal([]byte(readFile(t, repoRoot+"/config.example.yaml")), &example); err != nil {
		t.Fatal(err)
	}
	doc := readFile(t, filepath.Join(docs, inventory))
	places, files := stored(schema.String()), fileKeys("", example)
	// What must be found at least, or the patterns above have stopped matching.
	for _, want := range []string{"auth_audit", "challenge_sends.target_bidx", "idempotency_keys.response"} {
		if !slices.Contains(places, want) {
			t.Errorf("%s not found in the migrations", want)
		}
	}
	if want := "encryption.keyring_file"; !slices.Contains(files, want) {
		t.Errorf("%s not found in the example configuration", want)
	}
	for _, name := range append(places, files...) {
		if !strings.Contains(doc, "`"+name+"`") {
			t.Errorf("%s does not name %s", inventory, name)
		}
	}
}

// TestProblems: each fault of form is found.
func TestProblems(t *testing.T) {
	t.Parallel()
	const issue = "[#7](https://github.com/arafat-hasan/auth1/issues/7)"
	good := "| 1.1.1 | 1 | One | Met | It is. [`TestProblems`](checklist_test.go) |\n" +
		"| 1.1.2 | 2 | Two | Not met | It is not. " + issue + " |\n" +
		"| 1.1.3 | 2 | Three | Not applicable | No such thing. |\n" +
		"| 1.1.4 | 2 | Four | Duty | The proxy does it. |\n"
	for name, tt := range map[string]struct{ old, new, want string }{
		"nothing":               {"", "", ""},
		"a missing requirement": {"| 1.1.3 |", "| x |", "1.1.3 is missing"},
		"a requirement twice":   {"| 1.1.3 |", "| 1.1.2 |", "1.1.2 is there twice"},
		"an unknown one":        {"| 1.1.4 |", "| 9.9.9 |", "9.9.9 is no requirement of Level 1 or 2"},
		"another level":         {"| 1.1.1 | 1 |", "| 1.1.1 | 2 |", "1.1.1 is at Level 1, not 2"},
		"an unknown status":     {"| Duty |", "| Accepted |", `1.1.4 has the status "Accepted"`},
		"met on its word":       {"[`TestProblems`](checklist_test.go)", "", "1.1.1 is met without a file, a test or a case"},
		"met on another site":   {"(checklist_test.go)", "(https://example.org)", "1.1.1 is met without a file, a test or a case"},
		"not met, no issue":     {issue, "", "1.1.2 is not met without an issue"},
		"not met, no reason":    {"It is not. ", "", "1.1.2 has no reason"},
		"no reason":             {"No such thing.", "", "1.1.3 has no reason"},
		"no such file":          {"(checklist_test.go)", "(gone.go)", "gone.go does not exist"},
		"no such test":          {"`TestProblems`", "`TestGone`", "checklist_test.go has no TestGone"},
		"no such case":          {"It is. ", "T-99. ", "T-99 is no case of SDD §15"},
		"another issue":         {"issues/7", "issues/8", "does not go to that issue"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			doc := strings.Replace(good, tt.old, tt.new, 1)
			problems := checklistProblems([]string{"1.1.1 1", "1.1.2 2", "1.1.3 2", "1.1.4 2"}, doc)
			problems = append(problems, referenceProblems(".", doc, "| T-1 | A case |\n")...)
			if tt.want == "" && len(problems) != 0 ||
				tt.want != "" && !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tt.want) }) {
				t.Errorf("problems %q; want %q", problems, tt.want)
			}
		})
	}
}

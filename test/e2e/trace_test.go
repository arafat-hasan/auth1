package e2e

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// buildTag keeps the suite out of the default build (doc.go).
const buildTag = "e2e"

var (
	caseRow  = regexp.MustCompile(`(?m)^\| T-(\d+) \|`)
	caseLike = regexp.MustCompile(`(?m)^[ \t]*\|[^|\n]*T-\d[^|\n]*\|.*$`) // its first cell names a case
	caseTest = regexp.MustCompile(`^TestT(\d+)`)
)

// TestTraceability fails when an acceptance case of SDD §15 has no test here, when a test names a
// case the SDD does not have, and when a case would not run. It has no build tag, so that it runs
// with every "make test"; it reads the other files' sources, which the tag leaves out.
func TestTraceability(t *testing.T) {
	t.Parallel()
	sdd, err := os.ReadFile(filepath.Join("..", "..", "docs", "design.md"))
	if err != nil {
		t.Fatal(err)
	}
	cases, err := acceptanceCases(string(sdd))
	if err != nil {
		t.Fatal(err)
	}
	problems, err := trace(cases, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

// acceptanceCases returns the numbers of the table of acceptance cases in SDD §15.
func acceptanceCases(sdd string) ([]int, error) {
	_, section, ok := strings.Cut(sdd, "\n## 15. Verification\n")
	if !ok {
		return nil, fmt.Errorf("the SDD has no section 15, Verification")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	for _, row := range caseLike.FindAllString(section, -1) {
		if !caseRow.MatchString(row) {
			return nil, fmt.Errorf("not the row of a case, | T-<n> | …: %s", row)
		}
	}
	var cases []int
	for _, row := range caseRow.FindAllStringSubmatch(section, -1) {
		n, err := strconv.Atoi(row[1])
		if err != nil {
			return nil, err
		}
		if slices.Contains(cases, n) {
			return nil, fmt.Errorf("T-%d is in the SDD twice", n)
		}
		cases = append(cases, n)
	}
	if len(cases) == 0 {
		return nil, fmt.Errorf("section 15 of the SDD has no acceptance case")
	}
	return cases, nil
}

// trace compares cases with the tests TestT<n>… in dir and returns what is wrong, sorted by file.
func trace(cases []int, dir string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		return nil, err
	}
	// What "go test -tags e2e" builds in CI.
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled, ctx.BuildTags = "linux", "amd64", true, []string{buildTag}

	var problems []string
	tested := map[int]bool{}
	for _, file := range files {
		name := filepath.Base(file)
		built, err := ctx.MatchFile(dir, name)
		if err != nil {
			return nil, err
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		at := func(n ast.Node) string { return fmt.Sprintf("%s:%d", name, fset.Position(n.Pos()).Line) }
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			m := caseTest.FindStringSubmatch(fn.Name.Name)
			if m == nil {
				continue
			}
			n, err := strconv.Atoi(m[1])
			if err != nil {
				return nil, err
			}
			switch {
			case !slices.Contains(cases, n):
				problems = append(problems, fmt.Sprintf("%s: %s names T-%d, which SDD §15 does not have", at(fn), fn.Name.Name, n))
			case !built:
				problems = append(problems, fmt.Sprintf("%s: %s is not built with the tag %s alone", at(fn), fn.Name.Name, buildTag))
			case fn.Body == nil || !slices.ContainsFunc(fn.Body.List, func(s ast.Stmt) bool { return !isParallel(s) }):
				problems = append(problems, fmt.Sprintf("%s: %s is empty", at(fn), fn.Name.Name))
			default:
				tested[n] = true
			}
		}
		// Anywhere in the package: a helper that skips would skip its caller's case.
		ast.Inspect(f, func(node ast.Node) bool {
			if sel, ok := node.(*ast.SelectorExpr); ok && slices.Contains([]string{"Skip", "Skipf", "SkipNow"}, sel.Sel.Name) {
				problems = append(problems, fmt.Sprintf("%s: %s: no case may be skipped", at(sel), sel.Sel.Name))
			}
			return true
		})
	}
	for _, n := range cases {
		if !tested[n] {
			problems = append(problems, fmt.Sprintf("T-%d has no test: want func TestT%d…", n, n))
		}
	}
	return problems, nil
}

// isParallel reports whether the statement is t.Parallel(), which tests nothing.
func isParallel(s ast.Stmt) bool {
	e, ok := s.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := e.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Parallel"
}

func TestTraceProblems(t *testing.T) {
	t.Parallel()
	const (
		tagged = "//go:build e2e\n\npackage e2e\n\nimport \"testing\"\n\n"
		good   = tagged + "func TestT1First(t *testing.T) { t.Log() }\nfunc TestT2(t *testing.T) { t.Log() }\n"
	)
	tests := []struct {
		name, file, src string
		want            []string
	}{
		{"every case", "a_test.go", good, nil},
		{"a case without a test", "a_test.go", tagged + "func TestT1First(t *testing.T) { t.Log() }\n",
			[]string{"T-2 has no test: want func TestT2…"}},
		{"another number that starts alike", "a_test.go", tagged + "func TestT1(t *testing.T) { t.Log() }\nfunc TestT20(t *testing.T) { t.Log() }\n",
			[]string{"a_test.go:8: TestT20 names T-20, which SDD §15 does not have", "T-2 has no test: want func TestT2…"}},
		{"a skipped case", "a_test.go", strings.Replace(good, "t.Log()", `t.Skip("later")`, 1),
			[]string{"a_test.go:7: Skip: no case may be skipped"}},
		{"a helper that skips", "a_test.go", good + "func help(t *testing.T) { t.SkipNow() }\n",
			[]string{"a_test.go:9: SkipNow: no case may be skipped"}},
		{"an empty case", "a_test.go", tagged + "func TestT1(t *testing.T) { t.Log() }\nfunc TestT2(t *testing.T) {}\n",
			[]string{"a_test.go:8: TestT2 is empty", "T-2 has no test: want func TestT2…"}},
		{"a case that is only parallel", "a_test.go", tagged + "func TestT1(t *testing.T) { t.Log() }\nfunc TestT2(t *testing.T) { t.Parallel() }\n",
			[]string{"a_test.go:8: TestT2 is empty", "T-2 has no test: want func TestT2…"}},
		{"another build constraint", "a_test.go", strings.Replace(good, "e2e", "e2e && slow", 1),
			[]string{"a_test.go:7: TestT1First is not built with the tag e2e alone", "a_test.go:8: TestT2 is not built with the tag e2e alone",
				"T-1 has no test: want func TestT1…", "T-2 has no test: want func TestT2…"}},
		{"a file of another system", "a_windows_test.go", good,
			[]string{"a_windows_test.go:7: TestT1First is not built with the tag e2e alone", "a_windows_test.go:8: TestT2 is not built with the tag e2e alone",
				"T-1 has no test: want func TestT1…", "T-2 has no test: want func TestT2…"}},
		{"a test in a comment", "a_test.go", strings.Replace(good, "func TestT2", "// func TestT2", 1),
			[]string{"T-2 has no test: want func TestT2…"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tt.file), []byte(tt.src), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := trace([]int{1, 2}, dir)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
		})
	}
}

func TestAcceptanceCases(t *testing.T) {
	t.Parallel()
	const table = "\n## 15. Verification\n\n| T-1 | One | N-1 |\n| T-3 | Three, unlike T-9 | N-1 |\n\n## 16. More\n| T-4 | x |\n"
	if got, err := acceptanceCases(table); err != nil || !slices.Equal(got, []int{1, 3}) {
		t.Errorf("cases %v, %v; want 1 and 3", got, err)
	}
	for name, sdd := range map[string]string{
		"no section": "## 14. Other\n", "no spaces": strings.Replace(table, "| T-3 |", "|T-3|", 1),
		"bold": strings.Replace(table, "T-3 |", "**T-3** |", 1), "a letter": strings.Replace(table, "T-3 |", "T-3a |", 1), "no table": "\n## 15. Verification\n", "twice": strings.Replace(table, "| T-3 |", "| T-1 |", 1),
	} {
		if got, err := acceptanceCases(sdd); err == nil {
			t.Errorf("%s: cases %v; want an error", name, got)
		}
	}
}

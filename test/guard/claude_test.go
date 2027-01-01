package guard

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const root = "../.."

func TestCheckRule(t *testing.T) {
	t.Parallel()

	files := []string{"internal/app/signin.go", "internal/app/tokens/issuer.go", "Dockerfile"}
	long := "---\npaths: [Dockerfile]\n---\n" + strings.Repeat("x\n", MaxGuidanceLines)
	tests := []struct {
		name, rule string
		want       []string
	}{
		{"valid", "---\npaths:\n  - \"internal/app/{signin,tokens/issuer}*.go\"\n  - \"internal/**\"\n---\n\n# A\n", nil},
		{"** matches no directory too", "---\npaths: [\"internal/app/**/signin.go\"]\n---\n", nil},
		{"no frontmatter", "# A\n", []string{"no frontmatter"}},
		{"frontmatter without end", "---\npaths: [Dockerfile]\n", []string{"the frontmatter does not end"}},
		{"no paths", "---\npaths: []\n---\n", []string{"has no list of paths"}},
		{"another key", "---\npaths: [Dockerfile]\nglobs: x\n---\n", []string{`has the key "globs"; only paths is read`}},
		{"a path that is not text", "---\npaths: [1]\n---\n", []string{"has a path that is not text: 1"}},
		{"* stays in its directory", "---\npaths: [\"internal/*.go\"]\n---\n", []string{"has a path that matches no file: internal/*.go"}},
		{"one alternative gone", "---\npaths: [\"internal/app/{signin,gone}.go\"]\n---\n", []string{"has a path that matches no file: internal/app/gone.go"}},
		{"too long", long, []string{"has 203 lines, more than 200: split it"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := CheckRule([]byte(tt.rule), files); !slices.Equal(got, tt.want) {
				t.Errorf("CheckRule = %q, want %q", got, tt.want)
			}
		})
	}
	if got := CheckRule([]byte("---\npaths: [\"a\n---\n"), files); len(got) != 1 || !strings.HasPrefix(got[0], "frontmatter: ") {
		t.Errorf("CheckRule of invalid YAML = %q, want one frontmatter error", got)
	}
}

// TestClaudeMD keeps CLAUDE.md short. The notes on one area belong in its file of .claude/rules.
func TestClaudeMD(t *testing.T) {
	t.Parallel()
	if n := Lines(read(t, root+"/CLAUDE.md")); n > MaxGuidanceLines {
		t.Errorf("CLAUDE.md has %d lines, more than %d: move the notes on an area to its file in .claude/rules", n, MaxGuidanceLines)
	}
}

// TestClaudeRules checks that each rule file loads for files that exist, and only for them, and that
// CLAUDE.md lists it.
func TestClaudeRules(t *testing.T) {
	t.Parallel()

	files, err := Files(root)
	if err != nil {
		t.Fatalf("list files: %v", err)
	}
	index := string(read(t, root+"/CLAUDE.md"))
	for _, path := range glob(t, root+"/.claude/rules/*.md") {
		name := strings.TrimSuffix(filepath.Base(path), ".md")
		for _, problem := range CheckRule(read(t, path), files) {
			t.Errorf("%s %s", path, problem)
		}
		if !strings.Contains(index, "`"+name+"`") {
			t.Errorf("CLAUDE.md does not list the rule file %s", name)
		}
	}
}

// TestClaudeSkills checks that each skill can be found: its name is its directory's, and a
// description says when to use it.
func TestClaudeSkills(t *testing.T) {
	t.Parallel()
	for _, path := range glob(t, root+"/.claude/skills/*/SKILL.md") {
		fm, err := Frontmatter(read(t, path))
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if dir := filepath.Base(filepath.Dir(path)); fm["name"] != dir {
			t.Errorf("%s has the name %v, want %s", path, fm["name"], dir)
		}
		if d, _ := fm["description"].(string); d == "" {
			t.Errorf("%s has no description", path)
		}
	}
}

// TestClaudeHooks runs the hooks of .claude/settings.json as Claude Code does: the input on stdin,
// and exit 2 for a refusal.
func TestClaudeHooks(t *testing.T) {
	t.Parallel()
	for _, tool := range []string{"jq", "git", "gofmt"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("needs %s", tool)
		}
	}

	var settings struct {
		Hooks map[string][]struct {
			Hooks []struct{ Command string }
		}
	}
	if err := json.Unmarshal(read(t, root+"/.claude/settings.json"), &settings); err != nil {
		t.Fatalf("settings.json: %v", err)
	}
	project, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, event, file string) (int, string) {
		t.Helper()
		if len(settings.Hooks[event]) != 1 || len(settings.Hooks[event][0].Hooks) != 1 {
			t.Fatalf("settings.json has no single %s hook", event)
		}
		in, err := json.Marshal(map[string]any{"tool_input": map[string]string{"file_path": file}})
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "sh", "-c", settings.Hooks[event][0].Hooks[0].Command) //nolint:gosec // the repository's own hook
		cmd.Env = append(os.Environ(), "CLAUDE_PROJECT_DIR="+project)
		cmd.Stdin = bytes.NewReader(in)
		var stderr strings.Builder
		cmd.Stderr = &stderr
		_ = cmd.Run() // the exit code is the answer
		return cmd.ProcessState.ExitCode(), stderr.String()
	}

	repo := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		args = append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)
		if out, err := exec.CommandContext(t.Context(), "git", args...).CombinedOutput(); err != nil { //nolint:gosec // fixed arguments
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	put := func(name, text string) string {
		t.Helper()
		path := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	git("init", "-q", "-b", "master")
	merged := put("migrations/000001_init.up.sql", "SELECT 1;\n")
	git("add", ".")
	git("commit", "-q", "-m", "one")
	git("switch", "-q", "-c", "work")
	committed := put("migrations/000002_more.up.sql", "SELECT 2;\n")
	git("add", ".")
	git("commit", "-q", "-m", "two")

	for _, tt := range []struct {
		name, file string
		want       int
	}{
		{"a migration on master", merged, 2},
		{"a migration of this branch", committed, 0},
		{"a migration not yet written", filepath.Join(repo, "migrations/000003_new.up.sql"), 0},
		{"SQL elsewhere", put("deploy/000001_init.up.sql", ""), 0},
		{"generated code", filepath.Join(repo, "internal/http/gen/server_gen.go"), 2},
		{"other code", filepath.Join(repo, "internal/http/gen/gen.go"), 0},
	} {
		t.Run("protect "+tt.name, func(t *testing.T) {
			t.Parallel()
			got, msg := run(t, "PreToolUse", tt.file)
			if got != tt.want || (got == 2) != (msg != "") {
				t.Errorf("exit %d, %q; want %d, and a message only with 2", got, msg, tt.want)
			}
		})
	}

	t.Run("format", func(t *testing.T) {
		t.Parallel()
		file := put("a.go", "package a\nvar  x   = 1\n")
		if got, msg := run(t, "PostToolUse", file); got != 0 {
			t.Fatalf("exit %d: %s", got, msg)
		}
		if got, want := string(read(t, file)), "package a\n\nvar x = 1\n"; got != want {
			t.Errorf("formatted to %q, want %q", got, want)
		}
		if got, msg := run(t, "PostToolUse", put("bad.go", "package\n")); got != 2 || msg == "" {
			t.Errorf("a syntax error: exit %d, %q; want 2 and the error", got, msg)
		}
		text := put("a.md", "var  x\n")
		if got, _ := run(t, "PostToolUse", text); got != 0 || string(read(t, text)) != "var  x\n" {
			t.Errorf("a file that is not Go: exit %d or changed", got)
		}
	})
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // the repository's own files
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// glob returns the files that match, and fails when there are none.
func glob(t *testing.T, pattern string) []string {
	t.Helper()
	paths, err := filepath.Glob(pattern)
	if err != nil || len(paths) == 0 {
		t.Fatalf("%s matches nothing (%v)", pattern, err)
	}
	return paths
}

package deploy

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// script runs scripts/<name> in dir and returns its output, both streams, and whether it succeeded.
func script(t *testing.T, dir string, env []string, name string, args ...string) (string, bool) {
	t.Helper()
	path, err := filepath.Abs(filepath.Join(repoRoot, "scripts", name))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), path, args...) //nolint:gosec // the repository's own scripts
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

// releaseRepo is a clone in a temporary directory, with an origin whose master has two commits, the first
// without the entry of 1.0.0 in its changelog, and a branch beside it. gh is a stub that answers with what
// the file named by GH_RUNS holds.
type releaseRepo struct {
	dir string
	env []string
}

func newReleaseRepo(t *testing.T) releaseRepo {
	t.Helper()
	tmp := t.TempDir()
	origin, clone, bin := filepath.Join(tmp, "origin"), filepath.Join(tmp, "clone"), filepath.Join(tmp, "bin")
	git := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...) //nolint:gosec // the test's own arguments
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	put := func(path, data string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), mode); err != nil {
			t.Fatal(err)
		}
	}
	git(tmp, "init", "--quiet", "--initial-branch=master", origin)
	put(filepath.Join(origin, "CHANGELOG.md"), "# Changelog\n\n## What a version number means\n\nText.\n", 0o600)
	git(origin, "add", "--all")
	git(origin, "commit", "--quiet", "--message", "first")
	git(origin, "tag", "v0.9.0")
	put(filepath.Join(origin, "CHANGELOG.md"),
		"# Changelog\n\n## 1.0.0\n\nThe first.\n\n## 1.1.0\n\n## 0.1.0\n\nOld.\n", 0o600)
	git(origin, "commit", "--quiet", "--all", "--message", "second")
	for _, tag := range []string{"v1.0.0-rc.1", "v1.0.0-rc.0", "v1.0.0-beta.1", "v1.0", "1.0.0", "v01.0.0", "v1.1.0", "v1x0.0"} {
		git(origin, "tag", tag)
	}
	git(origin, "tag", "--annotate", "--message", "one", "v1.0.0")
	git(origin, "checkout", "--quiet", "-b", "side")
	git(origin, "commit", "--quiet", "--allow-empty", "--message", "beside master")
	git(origin, "tag", "v1.0.0-rc.9")
	git(origin, "checkout", "--quiet", "master")
	git(tmp, "clone", "--quiet", origin, clone)
	put(filepath.Join(bin, "gh"), "#!/bin/sh\necho \"$@\" >>\"$GH_RUNS.calls\"\ncat \"$GH_RUNS\"\n", 0o700)
	return releaseRepo{dir: clone, env: []string{"PATH=" + bin + ":" + os.Getenv("PATH"),
		"GITHUB_REPOSITORY=example/auth1", "GH_RUNS=" + filepath.Join(tmp, "runs")}}
}

// runs sets what GitHub answers about the commit's CI runs.
func (r releaseRepo) runs(t *testing.T, answer string) {
	t.Helper()
	path := strings.TrimPrefix(r.env[2], "GH_RUNS=")
	if err := os.WriteFile(path, []byte(answer), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestReleaseCheck: a tag of another form, on a commit that is not on master or whose CI did not pass, or
// without an entry in CHANGELOG.md, releases nothing (WP-93, review focus 4).
func TestReleaseCheck(t *testing.T) {
	t.Parallel()
	const green = `[{"status":"completed","conclusion":"success"}]`
	tests := []struct {
		name, tag, runs string
		ok              bool
		want            string
	}{
		{"a release", "v1.0.0", green, true, "version=1.0.0\n"},
		{"a release is no pre-release", "v1.0.0", green, true, "prerelease=false\n"},
		{"a pre-release", "v1.0.0-rc.1", green, true, "version=1.0.0-rc.1\n"},
		{"a pre-release is one", "v1.0.0-rc.1", green, true, "prerelease=true\n"},
		{"two numbers", "v1.0", green, false, "vX.Y.Z"},
		{"no v", "1.0.0", green, false, "vX.Y.Z"},
		{"a leading zero", "v01.0.0", green, false, "vX.Y.Z"},
		{"another character for the dot", "v1x0.0", green, false, "vX.Y.Z"},
		{"another pre-release", "v1.0.0-beta.1", green, false, "vX.Y.Z"},
		{"pre-release 0", "v1.0.0-rc.0", green, false, "vX.Y.Z"},
		{"no such tag", "v3.0.0", green, false, ""},
		{"not on master", "v1.0.0-rc.9", green, false, "not on master"},
		{"no entry", "v0.9.0", green, false, "CHANGELOG.md"},
		{"an empty entry", "v1.1.0", green, false, "CHANGELOG.md"},
		{"no CI run", "v1.0.0", `[]`, false, "CI"},
		{"CI failed", "v1.0.0", `[{"status":"completed","conclusion":"failure"}]`, false, "CI"},
		{"CI runs", "v1.0.0", `[{"status":"in_progress","conclusion":""}]`, false, "CI"},
		{"GitHub answers nothing", "v1.0.0", ``, false, "CI"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newReleaseRepo(t)
			r.runs(t, tt.runs)
			out, ok := script(t, r.dir, r.env, "release-check.sh", tt.tag)
			if ok != tt.ok || !strings.Contains(out, tt.want) {
				t.Errorf("ok %v, want %v with %q in:\n%s", ok, tt.ok, tt.want, out)
			}
		})
	}
}

// link is a Markdown link's target.
var link = regexp.MustCompile(`\]\(([^)\s]+)\)`)

// TestReleaseNotes: the notes are the version's entry and link the design and the contracts at the tag,
// each link to a file that exists (WP-93 "Done when").
func TestReleaseNotes(t *testing.T) {
	t.Parallel()
	const digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const base = "https://github.com/example/auth1/blob/"
	env := []string{"GITHUB_REPOSITORY=example/auth1"}
	for _, tag := range []string{"v1.0.0", "v1.0.0-rc.2"} {
		out, ok := script(t, repoRoot, env, "release-notes.sh", tag, "registry.example/auth1", digest)
		if !ok {
			t.Fatalf("%s: %s", tag, out)
		}
		linked := map[string]bool{}
		for _, m := range link.FindAllStringSubmatch(out, -1) {
			file, ok := strings.CutPrefix(m[1], base+tag+"/")
			if !ok {
				t.Errorf("%s: %s is no link at the tag", tag, m[1])
				continue
			}
			file, _, _ = strings.Cut(file, "#")
			linked[file] = true
			if _, err := os.Stat(filepath.Join(repoRoot, file)); err != nil {
				t.Errorf("%s: a link to a file that is not there: %v", tag, err)
			}
		}
		tdds, err := filepath.Glob(filepath.Join(repoRoot, "docs/tdd/TDD-*.md"))
		if err != nil || len(tdds) == 0 {
			t.Fatalf("no TDDs: %v", err)
		}
		want := []string{"docs/design.md", "api/openapi.yaml", "api/asyncapi.yaml"}
		for _, tdd := range tdds {
			want = append(want, strings.TrimPrefix(tdd, repoRoot+"/"))
		}
		for _, file := range want {
			if !linked[file] {
				t.Errorf("%s: no link to %s", tag, file)
			}
		}
		if !strings.Contains(out, "registry.example/auth1@"+digest) {
			t.Errorf("%s: the notes do not name the image by its digest", tag)
		}
		if !strings.Contains(out, "### What it does") || strings.Contains(out, "## What a version number means") {
			t.Errorf("%s: want the entry of 1.0.0 alone:\n%s", tag, out)
		}
		if rehearsal := strings.Contains(out, "pre-release"); rehearsal != (tag != "v1.0.0") {
			t.Errorf("%s: says that it is a pre-release: %v", tag, rehearsal)
		}
	}
	if out, ok := script(t, repoRoot, env, "release-notes.sh", "v9.9.9", "registry.example/auth1", digest); ok {
		t.Errorf("notes of a version without an entry:\n%s", out)
	}
	if out, ok := script(t, repoRoot, env, "release-notes.sh", "v1.0.0", "registry.example/auth1", "sha256:12"); ok {
		t.Errorf("notes with half a digest:\n%s", out)
	}
}

// TestImageBuildsAnywhere: a release is for linux/amd64 alone, which only release-image.sh may say, so that
// "make image" and the local stack go on building for the machine they run on (TDD-08 §8).
func TestImageBuildsAnywhere(t *testing.T) {
	t.Parallel()
	named := regexp.MustCompile(`(?i)amd64|arm64|x86_64|aarch64|platform:|--platform=linux`)
	for _, file := range []string{"Dockerfile", "Makefile", "deploy/compose/compose.yaml"} {
		data, err := os.ReadFile(filepath.Join(repoRoot, file)) //nolint:gosec // a file here
		if err != nil {
			t.Fatal(err)
		}
		if found := named.Find(data); found != nil {
			t.Errorf("%s names a platform: %s", file, found)
		}
	}
}

type workflow struct {
	On          map[string]yaml.Node
	Permissions map[string]string
	Jobs        map[string]struct {
		Needs       []string
		If          string
		Uses        string
		Permissions map[string]string
		ContinueOn  yaml.Node `yaml:"continue-on-error"`
		Steps       []struct {
			If         string
			Uses, Run  string
			With       map[string]string
			ContinueOn yaml.Node `yaml:"continue-on-error"`
		}
	}
}

func readWorkflow(t *testing.T, name string) (w workflow, raw string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, ".github/workflows", name)) //nolint:gosec // a workflow here
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &w); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return w, string(data)
}

// TestReleaseWorkflow: only the job that publishes may write anything, it waits for every other job, and
// what runs in a release is named by a commit (WP-93, review focus 3 and 6).
func TestReleaseWorkflow(t *testing.T) {
	t.Parallel()
	const publish = "publish"
	w, _ := readWorkflow(t, "release.yml")
	if triggers := slices.Collect(maps.Keys(w.On)); !slices.Equal(triggers, []string{"push"}) {
		t.Errorf("release.yml runs on %v, want a pushed tag alone", triggers)
	}
	if w.Permissions == nil || len(w.Permissions) > 0 {
		t.Errorf("release.yml grants %v to every job, want {}", w.Permissions)
	}
	if _, ok := w.Jobs[publish]; !ok {
		t.Fatalf("no job %s", publish)
	}
	called := []string{"release.yml"}
	for name, job := range w.Jobs {
		for scope, access := range job.Permissions {
			if access != "read" && name != publish {
				t.Errorf("the job %s has %s: %s", name, scope, access)
			}
		}
		if name != publish && !slices.Contains(w.Jobs[publish].Needs, name) {
			t.Errorf("%s does not wait for %s", publish, name)
		}
		// Either would let a later job run after a failure.
		if job.If != "" || !job.ContinueOn.IsZero() {
			t.Errorf("the job %s has a condition or goes on after an error", name)
		}
		for _, step := range job.Steps {
			if strings.Contains(step.If, "always") || strings.Contains(step.If, "cancelled") || !step.ContinueOn.IsZero() {
				t.Errorf("a step of the job %s runs after an error", name)
			}
			if strings.HasPrefix(step.Uses, "actions/checkout@") && step.With["persist-credentials"] != "false" {
				t.Errorf("the job %s leaves its token in the checkout", name)
			}
		}
		if file, ok := strings.CutPrefix(job.Uses, "./.github/workflows/"); ok {
			called = append(called, file)
		}
	}
	for _, file := range []string{"e2e.yml", "zap.yml"} {
		if !slices.Contains(called, file) {
			t.Errorf("release.yml does not run %s", file)
		}
		// Else it would run twice on a tag.
		if called, _ := readWorkflow(t, file); called.On["push"].Kind != 0 {
			t.Errorf("%s runs on a push of its own", file)
		}
	}
	uses := regexp.MustCompile(`(?m)^\s*(?:- )?uses: (.*)$`)
	pinned := regexp.MustCompile(`^[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$`)
	for _, file := range called {
		_, raw := readWorkflow(t, file)
		for _, m := range uses.FindAllStringSubmatch(raw, -1) {
			if !strings.HasPrefix(m[1], "./") && !pinned.MatchString(m[1]) {
				t.Errorf("%s: %q is not pinned by a commit, with its version as a comment", file, m[1])
			}
		}
	}
}

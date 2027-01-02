package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const root = "../.."

// contract reads a contract of this repository.
func contract(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "api", name)) //nolint:gosec // one of the two contracts
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// replaceOnce returns s with its first old replaced by with, and fails if s has no old: an edit that changes
// nothing would test nothing.
func replaceOnce(t *testing.T, s, old, with string) string {
	t.Helper()
	if !strings.Contains(s, old) {
		t.Fatalf("the contract no longer has %q: correct the test", old)
	}
	return strings.Replace(s, old, with, 1)
}

// cut returns s without what is between the first from and the next to.
func cut(t *testing.T, s, from, to string) string {
	t.Helper()
	before, rest, ok := strings.Cut(s, from)
	if !ok {
		t.Fatalf("the contract no longer has %q: correct the test", from)
	}
	_, after, ok := strings.Cut(rest, to)
	if !ok {
		t.Fatalf("the contract has no %q after %q: correct the test", to, from)
	}
	return before + to + after
}

// repo is a clone whose origin is a repository beside it, both in a temporary directory.
type repo struct {
	t             *testing.T
	origin, clone string
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...) //nolint:gosec // the arguments are the tests' own
	cmd.Dir = dir
	// Not the developer's settings: a signed or differently named tag would change the test.
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, data := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func contracts(t *testing.T) map[string]string {
	t.Helper()
	return map[string]string{
		"api/openapi.yaml":  contract(t, "openapi.yaml"),
		"api/asyncapi.yaml": contract(t, "asyncapi.yaml"),
	}
}

func newRepo(t *testing.T) *repo {
	t.Helper()
	dir := t.TempDir()
	r := &repo{t: t, origin: filepath.Join(dir, "origin"), clone: filepath.Join(dir, "clone")}
	git(t, dir, "init", "--quiet", "--initial-branch=master", r.origin)
	r.release("", contracts(t))
	git(t, dir, "clone", "--quiet", "--no-tags", r.origin, r.clone)
	return r
}

// release commits files to the origin and, with a tag, tags the commit.
func (r *repo) release(tag string, files map[string]string) {
	r.t.Helper()
	write(r.t, r.origin, files)
	git(r.t, r.origin, "add", "--all")
	git(r.t, r.origin, "commit", "--quiet", "--allow-empty", "--message", "release "+tag)
	if tag != "" {
		git(r.t, r.origin, "tag", "--annotate", "--message", tag, tag)
	}
}

// diff runs the script in the clone and returns its output and whether it passed.
func (r *repo) diff() (string, bool) {
	r.t.Helper()
	script, err := filepath.Abs(filepath.Join(root, "scripts", "spec-diff.sh"))
	if err != nil {
		r.t.Fatal(err)
	}
	cmd := exec.CommandContext(r.t.Context(), script) //nolint:gosec // the repository's own script
	cmd.Dir = r.clone
	out, err := cmd.CombinedOutput()
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok { //nolint:errorlint // CombinedOutput does not wrap it
			r.t.Fatalf("run %s: %v", script, err)
		}
	}
	return string(out), err == nil
}

// want fails the test unless the script passed or failed as said, with text in its output.
func (r *repo) want(pass bool, text string) {
	r.t.Helper()
	out, ok := r.diff()
	if ok != pass || !strings.Contains(out, text) {
		r.t.Errorf("passed %v, want %v with %q in:\n%s", ok, pass, text, out)
	}
}

// TestFindsRelease checks that the script compares with the newest release, and that it passes without
// comparing only when there is none (WP-93, review focus 1 and 5).
func TestFindsRelease(t *testing.T) {
	t.Parallel()
	t.Run("no release", func(t *testing.T) {
		t.Parallel()
		newRepo(t).want(true, "no release tag")
	})
	t.Run("a pre-release alone", func(t *testing.T) {
		t.Parallel()
		r := newRepo(t)
		r.release("v1.0.0-rc.1", nil)
		r.want(true, "no release tag")
	})
	t.Run("newest by number", func(t *testing.T) {
		t.Parallel()
		r := newRepo(t)
		for _, tag := range []string{"v1.9.0", "v1.10.0", "v1.10.1-rc.1", "v2"} {
			r.release(tag, nil)
		}
		r.want(true, "against v1.10.0\n")
	})
	t.Run("unreachable remote", func(t *testing.T) {
		t.Parallel()
		r := newRepo(t)
		r.release("v1.0.0", nil)
		if err := os.Rename(r.origin, r.origin+".gone"); err != nil {
			t.Fatal(err)
		}
		r.want(false, "")
	})
	for _, name := range []string{"api/openapi.yaml", "api/asyncapi.yaml"} {
		t.Run("release without "+name, func(t *testing.T) {
			t.Parallel()
			r := newRepo(t)
			if err := os.Remove(filepath.Join(r.origin, name)); err != nil {
				t.Fatal(err)
			}
			r.release("v1.0.0", nil)
			r.want(false, name)
		})
	}
	// CI's checkout is shallow, and a developer's is not and must not become so.
	t.Run("shallow clone", func(t *testing.T) {
		t.Parallel()
		r := newRepo(t)
		r.release("v1.0.0", nil)
		r.release("", nil)
		shallow := r.clone + "-shallow"
		git(t, t.TempDir(), "clone", "--quiet", "--depth=1", "--no-tags", "file://"+r.origin, shallow)
		r.clone = shallow
		r.want(true, "against v1.0.0\n")
	})
	t.Run("full clone stays full", func(t *testing.T) {
		t.Parallel()
		r := newRepo(t)
		r.release("v1.0.0", nil)
		r.want(true, "against v1.0.0\n")
		if got := git(t, r.clone, "rev-parse", "--is-shallow-repository"); got != "false\n" {
			t.Errorf("is the clone shallow: %s", got)
		}
	})
}

// TestOpenAPIChanges checks what fails and what passes against a released api/openapi.yaml. Every change
// raises the version, which has a test of its own.
func TestOpenAPIChanges(t *testing.T) {
	t.Parallel()
	const userAgent = "        user_agent: { type: string }\n"
	const deadline = "        deadline: { type: string, format: date-time, description: Drop the message after this time }\n"
	const signIn = "    SignInRequest:\n      type: object\n      required: [client_id, identifier, password]\n      properties:\n"
	tests := []struct {
		name string
		edit func(t *testing.T, s string) string
		pass bool
		want string
	}{
		{"new operation", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "paths:\n", "paths:\n  /v1/new:\n    get:\n      operationId: getNew\n"+
				"      responses:\n        '204': { description: Done }\n")
		}, true, ""},
		{"new optional request field", func(t *testing.T, s string) string {
			return replaceOnce(t, s, signIn, signIn+"        device: { type: string }\n")
		}, true, ""},
		{"new answer field", func(t *testing.T, s string) string {
			return replaceOnce(t, s, userAgent, userAgent+"        city: { type: string }\n")
		}, true, ""},
		{"removed operation", func(t *testing.T, s string) string {
			return cut(t, s, "  /v1/introspect:\n", "  /v1/directory/accounts/batch-get:\n")
		}, false, "/v1/introspect"},
		{"new required request field", func(t *testing.T, s string) string {
			return replaceOnce(t, s, signIn, strings.Replace(signIn, "password]", "password, device]", 1)+
				"        device: { type: string }\n")
		}, false, "new-required-request-property"},
		{"removed required answer field", func(t *testing.T, s string) string {
			s = replaceOnce(t, s, "created_at, last_used_at, current]", "created_at, last_used_at]")
			return replaceOnce(t, s, userAgent+"        current: { type: boolean }\n", userAgent)
		}, false, "response-required-property-removed"},
		{"removed optional answer field", func(t *testing.T, s string) string {
			return replaceOnce(t, s, userAgent, "")
		}, false, "response-optional-property-removed"},
		{"removed optional field of the webhook", func(t *testing.T, s string) string {
			return replaceOnce(t, s, deadline, "")
		}, false, "request-property-removed"},
		{"new error code", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "RATE_LIMITED, UNAVAILABLE]", "RATE_LIMITED, UNAVAILABLE, NEW]")
		}, true, ""},
		{"removed error code", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "RATE_LIMITED, UNAVAILABLE]", "UNAVAILABLE]")
		}, false, "RATE_LIMITED"},
		{"renamed error code", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "RATE_LIMITED, UNAVAILABLE]", "TOO_MANY, UNAVAILABLE]")
		}, false, "RATE_LIMITED"},
		{"error codes no longer listed", func(t *testing.T, s string) string {
			return cut(t, s, "          x-extensible-enum:\n", "        detail: { type: string }\n")
		}, false, "VALIDATION_FAILED"},
		{"new value of an answer", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "enum: [active, suspended, banned]", "enum: [active, suspended, banned, new]")
		}, false, "enum-value-added"},
		{"new password reason", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "contains_identifier, common]", "contains_identifier, common, new]")
		}, true, ""},
		{"removed password reason", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "contains_identifier, common]", "contains_identifier]")
		}, false, `no longer has "common"`},
		{"renamed password reason", func(t *testing.T, s string) string {
			return replaceOnce(t, s, "contains_identifier, common]", "contains_identifier, widespread]")
		}, false, `no longer has "common"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := newRepo(t)
			r.release("v1.0.0", nil)
			s := replaceOnce(t, contract(t, "openapi.yaml"), "  version: 1.0.0\n", "  version: 1.1.0\n")
			write(t, r.clone, map[string]string{"api/openapi.yaml": tt.edit(t, s)})
			r.want(tt.pass, tt.want)
		})
	}
}

// TestScriptComparesEvents checks that the script runs the comparison of this package too.
func TestScriptComparesEvents(t *testing.T) {
	t.Parallel()
	r := newRepo(t)
	r.release("v1.0.0", nil)
	s := replaceOnce(t, contract(t, "asyncapi.yaml"), "  version: 1.0.0\n", "  version: 1.1.0\n")
	s = replaceOnce(t, s, "                  - sign_in\n", "")
	write(t, r.clone, map[string]string{"api/asyncapi.yaml": s})
	r.want(false, "account.mfa_enrolled v1")
}

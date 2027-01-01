package guard

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// MaxGuidanceLines is the most lines of CLAUDE.md, which Claude Code loads whole in every session,
// and of a rule file: longer files cost context and are followed less well.
const MaxGuidanceLines = 200

// Lines counts the lines of a file, the last one with or without its newline.
func Lines(data []byte) int {
	n := bytes.Count(data, []byte("\n"))
	if len(data) > 0 && data[len(data)-1] != '\n' {
		n++
	}
	return n
}

// Frontmatter decodes the YAML between the --- lines that open a Markdown file.
func Frontmatter(data []byte) (map[string]any, error) {
	rest, ok := strings.CutPrefix(string(data), "---\n")
	if !ok {
		return nil, errors.New("no frontmatter")
	}
	head, _, ok := strings.Cut(rest, "\n---\n")
	if !ok {
		return nil, errors.New("the frontmatter does not end")
	}
	var out map[string]any
	if err := yaml.Unmarshal([]byte(head), &out); err != nil {
		return nil, fmt.Errorf("frontmatter: %w", err)
	}
	return out, nil
}

// CheckRule returns what is wrong with a file of .claude/rules: one without valid paths loads in
// every session, and one whose pattern matches none of files is silently off for it.
func CheckRule(data []byte, files []string) []string {
	var out []string
	if n := Lines(data); n > MaxGuidanceLines {
		out = append(out, fmt.Sprintf("has %d lines, more than %d: split it", n, MaxGuidanceLines))
	}
	fm, err := Frontmatter(data)
	if err != nil {
		return append(out, err.Error())
	}
	for key := range fm {
		if key != "paths" {
			out = append(out, fmt.Sprintf("has the key %q; only paths is read", key))
		}
	}
	paths, _ := fm["paths"].([]any)
	if len(paths) == 0 {
		return append(out, "has no list of paths")
	}
	for _, p := range paths {
		pattern, ok := p.(string)
		if !ok {
			out = append(out, fmt.Sprintf("has a path that is not text: %v", p))
			continue
		}
		for _, one := range expandBraces(pattern) {
			if !slices.ContainsFunc(files, globRegexp(one).MatchString) {
				out = append(out, fmt.Sprintf("has a path that matches no file: %s", one))
			}
		}
	}
	return out
}

var braces = regexp.MustCompile(`\{([^{}]*)\}`)

// expandBraces writes out each {a,b} of a pattern, so that every alternative is checked.
func expandBraces(pattern string) []string {
	m := braces.FindStringSubmatchIndex(pattern)
	if m == nil {
		return []string{pattern}
	}
	var out []string
	for alt := range strings.SplitSeq(pattern[m[2]:m[3]], ",") {
		out = append(out, expandBraces(pattern[:m[0]]+alt+pattern[m[1]:])...)
	}
	return out
}

// globRegexp is a pattern without braces as a regular expression: ** crosses directories, * does not.
func globRegexp(pattern string) *regexp.Regexp {
	re := regexp.QuoteMeta(pattern)
	re = strings.ReplaceAll(re, `\*\*/`, `(.*/)?`)
	re = strings.ReplaceAll(re, `\*\*`, `.*`)
	re = strings.ReplaceAll(re, `\*`, `[^/]*`)
	return regexp.MustCompile(`^` + re + `$`)
}

// Files lists the files under root by their slash-separated paths, without the directories of git
// and of Claude Code, whose worktrees hold other checkouts.
func Files(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == ".claude" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	return out, err
}

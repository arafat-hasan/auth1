package security

import (
	"os/exec"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var (
	composeFile = regexp.MustCompile(`^(docker-)?compose(\.[\w-]+)?\.ya?ml$`)
	pinnedImage = regexp.MustCompile(`(?m)^\s*image:.*@sha256:.*$`)
	// updatable is a pinned image that Dependabot can replace: written out after "image:", with no anchor
	// between.
	updatable = regexp.MustCompile(`^\s*image: [a-z0-9]\S*@sha256:[0-9a-f]{64}$`)
)

// TestDependabotCovers checks that .github/dependabot.yml lists the directory of every go.mod, Dockerfile
// and compose file with a pinned image, and no other, so that none is left without updates (TDD-08 §10.1).
func TestDependabotCovers(t *testing.T) {
	t.Parallel()
	var config struct {
		Updates []struct {
			Ecosystem   string   `yaml:"package-ecosystem"`
			Directory   string   `yaml:"directory"`
			Directories []string `yaml:"directories"`
		} `yaml:"updates"`
	}
	if err := yaml.Unmarshal([]byte(readFile(t, repoRoot+"/.github/dependabot.yml")), &config); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, u := range config.Updates {
		if u.Directory != "" {
			u.Directories = append(u.Directories, u.Directory)
		}
		for _, dir := range u.Directories {
			got = append(got, u.Ecosystem+" "+dir)
		}
	}

	cmd := exec.CommandContext(t.Context(), "git", "ls-files", "--cached", "--others", "--exclude-standard")
	cmd.Dir = repoRoot
	files, err := cmd.Output()
	if err != nil {
		t.Fatalf("git ls-files: %v", err)
	}
	want := []string{"github-actions /"}
	for file := range strings.Lines(string(files)) {
		file = strings.TrimSpace(file)
		dir := path.Dir("/" + file)
		switch name := path.Base(file); {
		case name == "go.mod":
			want = append(want, "gomod "+dir)
		case name == "Dockerfile":
			want = append(want, "docker "+dir)
		case composeFile.MatchString(name):
			images := pinnedImage.FindAllString(readFile(t, repoRoot+"/"+file), -1)
			if len(images) > 0 {
				want = append(want, "docker-compose "+dir)
			}
			for _, image := range images {
				if !updatable.MatchString(image) {
					t.Errorf("%s: Dependabot cannot update %q: write the image out after \"image: \"", file, strings.TrimSpace(image))
				}
			}
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if want = slices.Compact(want); !slices.Equal(got, want) {
		t.Errorf("dependabot.yml lists\n%q, want\n%q", got, want)
	}
}

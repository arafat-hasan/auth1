package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"

	"go.yaml.in/yaml/v3"
)

const eventsFile = "asyncapi.yaml"

var contractFiles = []string{"openapi.yaml", eventsFile}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: specdiff <directory of the release's contracts> <directory of these>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "specdiff:", err)
		os.Exit(1)
	}
}

func run(releasedDir, currentDir string) error {
	var failures []error
	for _, name := range contractFiles {
		released, err := os.ReadFile(filepath.Join(releasedDir, name)) //nolint:gosec // named by the caller
		if err != nil {
			return err
		}
		current, err := os.ReadFile(filepath.Join(currentDir, name)) //nolint:gosec // named by the caller
		if err != nil {
			return err
		}
		if err := checkVersion(released, current); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", name, err))
		}
		compare := goneValues
		if name == eventsFile {
			compare = breakingEvents
		}
		breaking, err := compare(released, current)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		for _, b := range breaking {
			failures = append(failures, fmt.Errorf("%s: breaking: %s", name, b))
		}
	}
	return errors.Join(failures...)
}

// version is a semantic version without a pre-release part: a contract has none.
type version [3]int

var versionForm = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$`)

func infoVersion(contract []byte) (version, error) {
	var doc struct {
		Info struct {
			Version string `yaml:"version"`
		} `yaml:"info"`
	}
	if err := yaml.Unmarshal(contract, &doc); err != nil {
		return version{}, err
	}
	m := versionForm.FindStringSubmatch(doc.Info.Version)
	if m == nil {
		return version{}, fmt.Errorf("info.version is %q, want X.Y.Z", doc.Info.Version)
	}
	var v version
	for i := range v {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return version{}, err
		}
		v[i] = n
	}
	return v, nil
}

// checkVersion fails when current differs from released, if only in a description, and its version is not
// higher.
func checkVersion(released, current []byte) error {
	was, err := infoVersion(released)
	if err != nil {
		return fmt.Errorf("the released contract: %w", err)
	}
	is, err := infoVersion(current)
	if err != nil {
		return err
	}
	if !bytes.Equal(released, current) && slices.Compare(is[:], was[:]) <= 0 {
		return fmt.Errorf("it differs from the released one, whose info.version is %d.%d.%d: raise it", was[0], was[1], was[2])
	}
	return nil
}

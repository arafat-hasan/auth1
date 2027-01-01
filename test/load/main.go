package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/arafat-hasan/auth1/internal/config"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:])
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "load:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("want a command: run or hash")
	}
	switch args[0] {
	case "run":
		return runLoad(ctx, args[1:])
	case "hash":
		return runHash(ctx, args[1:])
	case "hash-point":
		return runHashPoint(ctx, args[1:])
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// repoRoot returns the repository's directory, from any directory in it.
func repoRoot() string {
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		return "."
	}
	return filepath.Dir(strings.TrimSpace(string(out)))
}

// stackConfig is auth1's configuration in the stack.
func stackConfig(root string) string {
	return filepath.Join(root, "test", "load", "stack", "config.yaml")
}

// exampleSecrets is the directory of the public keys that the stack runs with.
func exampleSecrets(root string) string { return filepath.Join(root, "testdata", "example", "secrets") }

// checkArgon2 refuses parameters below the floors of TDD-08 §3.1, which auth1 itself does not hold to in
// development: a figure for them could only mislead.
func checkArgon2(a config.Argon2) error {
	if a.Memory < 19*config.MiB || a.Memory > config.GiB || a.Iterations < 2 || a.Iterations > 16 {
		return fmt.Errorf("argon2id with %s and %d iterations: the floors are 19MiB and 2, the bounds 1GiB and 16", a.Memory, a.Iterations)
	}
	if a.MaxConcurrent < 1 {
		return errors.New("at least one hash at once")
	}
	return nil
}

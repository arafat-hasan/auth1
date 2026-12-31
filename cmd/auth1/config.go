package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/arafat-hasan/auth1/internal/adapters/keyring"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/domain/flow"
	"github.com/arafat-hasan/auth1/internal/domain/identifier"
	"github.com/arafat-hasan/auth1/internal/domain/message"
	"github.com/arafat-hasan/auth1/internal/domain/password"
)

// errConfigInvalid is returned by "config check" after it has printed the problems.
var errConfigInvalid = errors.New("configuration invalid")

// newConfigCmd builds "auth1 config". environ supplies the AUTH1_ overrides (os.Environ in main).
func newConfigCmd(environ func() []string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Configuration commands",
	}

	var path string
	check := &cobra.Command{
		Use:   "check",
		Short: "Load and validate a configuration and its secret files, then exit",
		Long: "Load a configuration file with its AUTH1_ environment overrides, apply every rule " +
			"and security floor, check that each secret file exists and is readable, and validate " +
			"the signing keyring (without the database). " +
			"Exits 0 when the configuration is valid and 1 otherwise.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return checkConfig(cmd, path, environ())
		},
	}
	check.Flags().StringVar(&path, "config", "", "configuration file (YAML)")
	_ = check.MarkFlagRequired("config")
	cmd.AddCommand(check)
	return cmd
}

// checkConfig prints "configuration OK" or every problem from loading and validating, one per
// line. A valid configuration's keyring and key files are then parsed as serve would. A file that
// cannot be read or parsed is returned as an error.
func checkConfig(cmd *cobra.Command, path string, environ []string) error {
	cfg, problems, err := loadConfig(path, environ)
	if err != nil {
		return err
	}
	if len(problems) == 0 {
		var registry *identifier.Registry
		registry, problems = loadIdentifiers(cfg)
		if registry != nil {
			on, recoveryProblems := loadRecovery(cfg, registry)
			problems = append(problems, recoveryProblems...)
			problems = append(problems, loadSignInCodes(cfg, registry)...)
			_, bootstrapProblems := loadBootstrap(cfg, registry)
			problems = append(problems, bootstrapProblems...)
			if !on && len(recoveryProblems) == 0 {
				warnings(cmd.ErrOrStderr()).Warn(recoveryOffWarning)
			}
		}
		types, typeProblems := loadMessageTypes(cfg)
		problems = append(problems, typeProblems...)
		if registry != nil && types != nil {
			// Its warnings, a type with no template, go to stderr: they do not fail the check.
			_, directProblems := loadDirect(cfg, registry, types, nil, warnings(cmd.ErrOrStderr()))
			problems = append(problems, directProblems...)
		}
		policy, passwordProblems := loadPasswordPolicy(cfg)
		problems = append(problems, passwordProblems...)
		if len(passwordProblems) == 0 {
			warnDenyList(warnings(cmd.ErrOrStderr()), cfg, policy)
		}
		_, serviceProblems := loadServiceAuth(cfg)
		problems = append(problems, serviceProblems...)
		warnResolverCallers(warnings(cmd.ErrOrStderr()), cfg)
		_, clientKeyProblems := loadClientKeys(cfg, nil, slog.New(slog.DiscardHandler))
		problems = append(problems, clientKeyProblems...)
		_, keyProblems := loadCryptoKeys(cfg, slog.New(slog.DiscardHandler), nil)
		problems = append(problems, keyProblems...)
		problems = append(problems, keyringProblems(cfg)...)
	}
	out := cmd.OutOrStdout()
	if len(problems) == 0 {
		_, err := fmt.Fprintln(out, "configuration OK")
		return err
	}
	return printProblems(out, problems)
}

// warnings is config check's logger for warnings that do not fail the check: text lines on w,
// without a time.
func warnings(w io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		},
	}))
}

// keyringProblems loads and validates the signing keyring, without the database, and returns
// one problem per failure.
func keyringProblems(cfg *config.Config) []*config.Problem {
	_, err := keyring.Load(cfg.Keys.KeyringFile.Path())
	if err == nil {
		return nil
	}
	var out []*config.Problem
	for _, line := range strings.Split(err.Error(), "\n") {
		out = append(out, &config.Problem{Path: "keys.keyring_file", Message: line})
	}
	return out
}

// loadConfig loads path with its environ overrides and validates it. It returns the problems
// found, or an error when the file cannot be read or parsed.
func loadConfig(path string, environ []string) (*config.Config, []*config.Problem, error) {
	cfg, err := config.Load(path, environ)
	problems := config.Problems(err)
	if err != nil && len(problems) == 0 {
		return nil, nil, err
	}
	if cfg != nil {
		problems = append(problems, config.Problems(cfg.Validate())...)
	}
	return cfg, problems, nil
}

// loadIdentifiers checks the identifier policy against the built-in identifier types
// (TDD-01 §2.4) and returns the registry, or one problem per failure. It runs on a configuration
// that has passed Validate, which checks the policy's syntax, so a value is not reported twice.
func loadIdentifiers(cfg *config.Config) (*identifier.Registry, []*config.Problem) {
	policies := make(map[string]identifier.Policy, len(cfg.Identifiers))
	for name, p := range cfg.Identifiers {
		policies[name] = identifier.Policy{
			Required:     p.Required,
			Verify:       flow.Method(p.Verify),
			SignIn:       p.SignIn,
			CallingCodes: p.CallingCodes,
		}
	}
	r, err := identifier.NewRegistry(identifier.Builtin(), policies)
	var pe identifier.PolicyErrors
	if !errors.As(err, &pe) {
		return r, nil
	}
	out := make([]*config.Problem, len(pe))
	for i, e := range pe {
		out[i] = &config.Problem{Path: e.Path(), Message: e.Message}
	}
	return nil, out
}

// loadPasswordPolicy reads passwords.deny_list_file into the password policy (TDD-03 §2). It
// runs after Validate, which has checked that the file exists; a problem names the line, never
// its contents.
func loadPasswordPolicy(cfg *config.Config) (password.Policy, []*config.Problem) {
	p := password.Policy{MinLength: cfg.Passwords.MinLength, MaxLength: cfg.Passwords.MaxLength}
	f, err := os.Open(cfg.Passwords.DenyListFile)
	if err == nil {
		defer func() { _ = f.Close() }()
		p.DenyList, err = password.ParseDenyList(f)
	}
	if err != nil {
		return password.Policy{}, []*config.Problem{{Path: "passwords.deny_list_file", Message: err.Error()}}
	}
	return p, nil
}

// minDenyList is how many entries that the length policy allows the deny-list should have (TDD-03 §2).
const minDenyList = 3000

// warnDenyList warns of a deny-list too short to refuse the commonest passwords. Development, whose
// list is usually empty, gets no warning.
func warnDenyList(logger *slog.Logger, cfg *config.Config, p password.Policy) {
	if cfg.App.Environment == config.EnvDevelopment {
		return
	}
	if n := p.DenyList.Within(p.MinLength, p.MaxLength); n < minDenyList {
		logger.Warn("passwords.deny_list_file has too few passwords that the length policy allows: common passwords are accepted",
			slog.Int("entries", n), slog.Int("want", minDenyList))
	}
}

// loadMessageTypes applies delivery.types to the message purposes (TDD-06 §7). It runs after
// Validate: internal/config cannot know the purposes, which live in internal/domain/message.
func loadMessageTypes(cfg *config.Config) (*message.Types, []*config.Problem) {
	types, errs := message.NewTypes(cfg.Delivery.Types)
	if len(errs) == 0 {
		return types, nil
	}
	out := make([]*config.Problem, len(errs))
	for i, e := range errs {
		out[i] = &config.Problem{Path: e.Path(), Message: e.Message}
	}
	return nil, out
}

// printProblems writes the problem count and each problem to out, and returns errConfigInvalid.
func printProblems(out io.Writer, problems []*config.Problem) error {
	if _, err := fmt.Fprintf(out, "configuration has %d problem(s):\n", len(problems)); err != nil {
		return err
	}
	for _, p := range problems {
		if _, err := fmt.Fprintf(out, "  - %s\n", p); err != nil {
			return err
		}
	}
	return errConfigInvalid
}

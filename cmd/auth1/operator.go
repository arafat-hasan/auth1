package main

import (
	"fmt"

	"github.com/spf13/cobra"
	"github.com/uptrace/bun"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/config"
	"github.com/arafat-hasan/auth1/internal/ops"
)

// operatorEnv is what an operator command runs with.
type operatorEnv struct {
	actor string
	cfg   *config.Config
	db    *bun.DB
	uow   *postgres.UnitOfWork
	audit *postgres.Audit
}

// operatorCmd makes c an operator command (TDD-08 §1): it registers the required --config and
// --actor; check validates the arguments and flags before the configuration is read; run gets the
// database, connected as the service (database.dsn_file). environ supplies the AUTH1_ overrides.
func operatorCmd(environ func() []string, c *cobra.Command, check func(args []string) error,
	run func(c *cobra.Command, args []string, e operatorEnv) error,
) *cobra.Command {
	var path, actor string
	c.Flags().StringVar(&path, "config", "", "configuration file (YAML)")
	c.Flags().StringVar(&actor, "actor", "", "the operator running the command, for the audit log (required)")
	_ = c.MarkFlagRequired("config")
	_ = c.MarkFlagRequired("actor")
	c.RunE = func(c *cobra.Command, args []string) error {
		if err := ops.CheckActor(actor); err != nil {
			return fmt.Errorf("--actor: %w", err)
		}
		if err := check(args); err != nil {
			return err
		}
		cfg, problems, err := loadConfig(path, environ())
		if err != nil {
			return err
		}
		if len(problems) > 0 {
			return printProblems(c.ErrOrStderr(), problems)
		}
		db, err := postgres.Open(cfg.Database, cfg.App.Environment)
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()
		return run(c, args, operatorEnv{actor: actor, cfg: cfg, db: db,
			uow: postgres.NewUnitOfWork(db, cfg.Database.AcquireTimeout, noop.NewTracerProvider()), audit: postgres.NewAudit(db)})
	}
	return c
}

// noCheck is the check of a command without arguments of its own.
func noCheck([]string) error { return nil }

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/app"
	"github.com/arafat-hasan/auth1/internal/ops"
)

// maxOutboxList bounds outbox list --limit.
const maxOutboxList = 1000

// newOutboxCmd builds "auth1 outbox": the operator commands on parked outbox rows (TDD-06 §3.1,
// TDD-08 §1), each audited as --actor. environ supplies the AUTH1_ overrides (os.Environ in
// main). They connect as the service (database.dsn_file).
func newOutboxCmd(environ func() []string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "outbox",
		Short: "List, retry and skip parked outbox rows",
		Long: "A row is parked when the relay gave up on it. A parked event holds back its account's " +
			"later events until it is retried or skipped. Every command is audited as --actor.",
	}

	// withOutbox registers --config and --actor on c; check validates the arguments before the
	// configuration is read; run gets the commands on the database.
	withOutbox := func(c *cobra.Command, check func(args []string) error,
		run func(c *cobra.Command, args []string, o *ops.Outbox, actor string) error,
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
			o, err := ops.NewOutbox(postgres.NewParkedOutbox(db),
				postgres.NewUnitOfWork(db, cfg.Database.AcquireTimeout, noop.NewTracerProvider()), postgres.NewAudit(db))
			if err != nil {
				return err
			}
			return run(c, args, o, actor)
		}
		return c
	}

	var parked bool
	var limit int
	list := withOutbox(&cobra.Command{
		Use:   "list --parked",
		Short: "List parked rows, oldest first",
		Args:  cobra.NoArgs,
	}, func([]string) error {
		if !parked {
			return errors.New("only --parked rows can be listed")
		}
		if limit < 1 || limit > maxOutboxList {
			return fmt.Errorf("--limit %d is not from 1 to %d", limit, maxOutboxList)
		}
		return nil
	}, func(c *cobra.Command, _ []string, o *ops.Outbox, actor string) error {
		rows, err := o.List(c.Context(), actor, limit)
		if err != nil {
			return err
		}
		return printParked(c.OutOrStdout(), rows)
	})
	list.Flags().BoolVar(&parked, "parked", false, "list the parked rows (required)")
	list.Flags().IntVar(&limit, "limit", 100, fmt.Sprintf("at most this many rows (1 to %d)", maxOutboxList))

	change := func(use, short, done string, act func(*ops.Outbox) func(ctx context.Context, actor string, id uuid.UUID) (app.ParkedRow, error)) *cobra.Command {
		var id uuid.UUID
		return withOutbox(&cobra.Command{
			Use:   use + " <id>",
			Short: short,
			Args:  cobra.ExactArgs(1),
		}, func(args []string) error {
			var err error
			if id, err = uuid.Parse(args[0]); err != nil {
				return fmt.Errorf("%q is not an outbox row id", args[0])
			}
			return nil
		}, func(c *cobra.Command, _ []string, o *ops.Outbox, actor string) error {
			row, err := act(o)(c.Context(), actor, id)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(c.OutOrStdout(), "%s %s (%s %s)\n", done, row.ID, row.Destination, row.Type)
			return err
		})
	}
	retry := change("retry", "Make a parked row due again, its attempts reset", "retried",
		func(o *ops.Outbox) func(context.Context, string, uuid.UUID) (app.ParkedRow, error) { return o.Retry })
	skip := change("skip", "Mark a parked row published without sending it", "skipped",
		func(o *ops.Outbox) func(context.Context, string, uuid.UUID) (app.ParkedRow, error) { return o.Skip })

	cmd.AddCommand(list, retry, skip)
	return cmd
}

// printParked writes the rows as a table: never their bodies.
func printParked(out io.Writer, rows []app.ParkedRow) error {
	if len(rows) == 0 {
		_, err := fmt.Fprintln(out, "no parked rows")
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(w, "ID\tDESTINATION\tTYPE\tSUBJECT\tATTEMPTS\tPARKED AT\tLAST ERROR"); err != nil {
		return err
	}
	for _, r := range rows {
		subject := "-"
		if r.Subject != uuid.Nil {
			subject = r.Subject.String()
		}
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", r.ID, r.Destination, r.Type, subject,
			r.Attempts, r.ParkedAt.Format(time.RFC3339), r.LastError); err != nil {
			return err
		}
	}
	return w.Flush()
}

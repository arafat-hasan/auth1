package main

import (
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/adapters/system"
	"github.com/arafat-hasan/auth1/internal/ops"
)

// confirmAllAccounts is what --confirm must say for a command on every account. A word on the
// command line, not a prompt, so that a job without a terminal can say it too (TDD-08 §1).
const confirmAllAccounts = "all-accounts"

// newSessionsCmd builds "auth1 sessions": the operator commands on sessions (TDD-04 §2).
func newSessionsCmd(environ func() []string) *cobra.Command {
	cmd := &cobra.Command{Use: "sessions", Short: "Revoke sessions"}
	var accountID, confirm string
	var id uuid.UUID
	var revoke *cobra.Command
	revoke = operatorCmd(environ, &cobra.Command{
		Use:   "revoke-all (--account <id> | --confirm " + confirmAllAccounts + ")",
		Short: "Revoke every live session, of one account or of all",
		Long: "Without --account it signs out everybody, and needs --confirm " + confirmAllAccounts + ". " +
			"It revokes the sessions that were live when it started, in batches; an interrupted run " +
			"keeps what it did, and running it again does the rest. Each run has its own start: another one " +
			"also signs out whoever signed in after the last. Access tokens already issued stay valid until " +
			"they expire (tokens.access_ttl) wherever only their signature is checked.",
		Args: cobra.NoArgs,
	}, func([]string) error {
		if !revoke.Flags().Changed("account") {
			if confirm != confirmAllAccounts {
				return fmt.Errorf("give --account <id>, or --confirm %s to sign out every account", confirmAllAccounts)
			}
			return nil
		}
		if confirm != "" {
			return errors.New("--account and --confirm exclude each other")
		}
		var err error
		if id, err = uuid.Parse(accountID); err != nil || id == uuid.Nil {
			return fmt.Errorf("--account: %q is not an account id", accountID)
		}
		return nil
	}, func(c *cobra.Command, _ []string, e operatorEnv) error {
		s, err := ops.NewSessions(postgres.NewOperatorSessions(e.db), e.uow, postgres.NewOutbox(e.db, system.UUIDv7{}), e.audit, ops.SessionBatch, ops.SettleWait)
		if err != nil {
			return err
		}
		out := c.OutOrStdout()
		if id != uuid.Nil {
			n, err := s.RevokeAccount(c.Context(), e.actor, id)
			if err != nil {
				return err
			}
			if _, err = fmt.Fprintf(out, "revoked %s of account %s\n", plural(n, "session"), id); err != nil {
				return err
			}
		} else {
			got, err := s.RevokeAll(c.Context(), e.actor)
			if err != nil && !errors.Is(err, ops.ErrNotAudited) {
				return fmt.Errorf("stopped after revoking %s of %s; run it again for the rest: %w",
					plural(got.Sessions, "session"), plural(got.Accounts, "account"), err)
			}
			if _, perr := fmt.Fprintf(out, "revoked %s of %s\n", plural(got.Sessions, "session"), plural(got.Accounts, "account")); perr != nil || err != nil {
				return errors.Join(err, perr)
			}
		}
		_, err = fmt.Fprintf(out, "access tokens already issued stay valid for up to %s where they are checked offline; "+
			"introspection refuses them now\n", e.cfg.Tokens.AccessTTL)
		return err
	})
	revoke.Flags().StringVar(&accountID, "account", "", "revoke this account's sessions only")
	revoke.Flags().StringVar(&confirm, "confirm", "", "must be "+confirmAllAccounts+" to revoke every account's sessions")
	cmd.AddCommand(revoke)
	return cmd
}

// plural is n and its noun, in the plural but for one.
func plural(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return fmt.Sprintf("%d %s", n, noun)
}

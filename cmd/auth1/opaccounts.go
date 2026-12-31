package main

import (
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/ops"
)

// newAccountsCmd builds "auth1 accounts": the operator command that erases an account (TDD-01 §5.1).
func newAccountsCmd(environ func() []string) *cobra.Command {
	cmd := &cobra.Command{Use: "accounts", Short: "Erase a deleted account's personal data"}
	var confirm string
	var id uuid.UUID
	erase := operatorCmd(environ, &cobra.Command{
		Use:   "erase <id> --confirm <id>",
		Short: "Erase the personal data of a deleted account, for good",
		Long: "It replaces the display name and the identifiers, deletes the account's credentials, flows, sessions and messages, " +
			"and clears the addresses and user agents of its audit rows. It cannot be undone. The account must be " +
			"deleted first; the account row, its roles, its events and its audit rows stay.",
		Args: cobra.ExactArgs(1),
	}, func(args []string) error {
		var err error
		if id, err = uuid.Parse(args[0]); err != nil || id == uuid.Nil {
			return fmt.Errorf("%q is not an account id", args[0])
		}
		if confirm != args[0] {
			return fmt.Errorf("an erasure cannot be undone: repeat the account id as --confirm %s", args[0])
		}
		return nil
	}, func(c *cobra.Command, _ []string, e operatorEnv) error {
		keys, problems := loadCryptoKeys(e.cfg, slog.New(slog.NewTextHandler(c.ErrOrStderr(), nil)), nil)
		if len(problems) > 0 {
			return printProblems(c.ErrOrStderr(), problems)
		}
		bidx, err := crypto.NewBlindIndex(keys.blindIndex)
		if err != nil {
			return err
		}
		a, err := ops.NewAccounts(postgres.NewOperatorAccounts(e.db, crypto.NewFieldCrypto(keys.fields), bidx), e.uow, e.audit)
		if err != nil {
			return err
		}
		n, err := a.Erase(c.Context(), e.actor, id)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(c.OutOrStdout(), "erased account %s: replaced the display name and %s; deleted %s, %s, %s, %s, %s and %s (%d unsent); cleared %s\n",
			id, plural(n.Identifiers, "identifier"), plural(n.Flows, "flow"), plural(n.Challenges, "challenge"), plural(n.Sessions, "session"),
			plural(n.Throttles, "throttle"), plural(n.Credentials, "credential"), plural(n.Messages, "message"), n.Unsent, plural(n.AuditRows, "audit row"))
		return err
	})
	erase.Flags().StringVar(&confirm, "confirm", "", "the account id again (required)")
	cmd.AddCommand(erase)
	return cmd
}

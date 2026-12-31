package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/arafat-hasan/auth1/internal/adapters/crypto"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/ops"
)

// newCryptoCmd builds "auth1 crypto": the operator commands that finish a rotation of the field
// key or of the blind-index key (TDD-01 §3).
func newCryptoCmd(environ func() []string) *cobra.Command {
	cmd := &cobra.Command{Use: "crypto", Short: "Re-encrypt the stored values, or rebuild the blind indexes, after a key change"}
	// withKeys is operatorCmd with the configured keys.
	withKeys := func(c *cobra.Command, check func(args []string) error, run func(c *cobra.Command, keys *cryptoKeys, e operatorEnv) error) *cobra.Command {
		return operatorCmd(environ, c, check, func(c *cobra.Command, _ []string, e operatorEnv) error {
			keys, problems := loadCryptoKeys(e.cfg, slog.New(slog.NewTextHandler(c.ErrOrStderr(), nil)), nil)
			if len(problems) > 0 {
				return printProblems(c.ErrOrStderr(), problems)
			}
			return run(c, keys, e)
		})
	}
	var key uint16
	reencrypt := withKeys(&cobra.Command{
		Use:   "reencrypt --key <id>",
		Short: "Move every encrypted value to the active field key",
		Long: "Run it beside the running service once every replica has loaded the keyring with the new " +
			"active key: each logs \"keyring reloaded\" with the field keyring's file within 30 s of the change " +
			"reaching its mount, and one started since has it already. --key is that key's id: the " +
			"command refuses to run when its own keyring has another active. An interrupted run keeps " +
			"what it did, and running it again does the rest. Remove the old key from the keyring only " +
			"after a run that succeeded and moved 0 values; one that says INCOMPLETE did not.",
		Args: cobra.NoArgs,
	}, func([]string) error {
		if key == 0 {
			return errors.New("give --key <id>, the id of the new active field key")
		}
		return nil
	}, func(c *cobra.Command, keys *cryptoKeys, e operatorEnv) error {
		fc := crypto.NewFieldCrypto(keys.fields)
		f, err := ops.NewFields(postgres.NewOperatorFields(e.db, fc), e.audit, ops.ResealWait)
		if err != nil {
			return err
		}
		got, err := f.Reencrypt(c.Context(), e.actor, key)
		if errors.Is(err, ops.ErrKeyNotActive) {
			return err // nothing ran
		}
		if perr := printReencrypted(c.OutOrStdout(), got, err == nil || errors.Is(err, ops.ErrNotAudited)); err == nil {
			err = perr
		}
		return err
	})
	reencrypt.Flags().Uint16Var(&key, "key", 0, "the id of the new active field key (required)")
	rebuild := withKeys(&cobra.Command{
		Use:   "rebuild-bidx",
		Short: "Recompute every blind index under the configured key",
		Long: "Stop every replica, replace encryption.blind_index_key_file, run it, then start the replicas " +
			"with the new key. It refuses while the service's database role has another connection. It is one " +
			"transaction: an interrupted run changes nothing. If it says that the commit was not confirmed, run it " +
			"again with the same key before anything else: the indexes may be under the new key already.",
		Args: cobra.NoArgs,
	}, noCheck, func(c *cobra.Command, keys *cryptoKeys, e operatorEnv) error {
		bidx, err := crypto.NewBlindIndex(keys.blindIndex)
		if err != nil {
			return err
		}
		x, err := ops.NewIndexes(postgres.NewOperatorIndexes(e.db, crypto.NewFieldCrypto(keys.fields), bidx), e.uow, e.audit)
		if err != nil {
			return err
		}
		n, err := x.Rebuild(c.Context(), e.actor)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(c.OutOrStdout(), "rebuilt the indexes of %s, %s and %s; deleted %s\n", plural(n.Identifiers, "identifier"),
			plural(n.Challenges, "challenge"), plural(n.Sends, "send"), plural(n.BootstrapKeys, "bootstrap key"))
		return err
	})
	cmd.AddCommand(reencrypt, rebuild)
	return cmd
}

// printReencrypted writes what a run did: columns, counts and row ids, never a value. A run that did
// not complete says so first, since "moved 0 values" is what lets an operator remove the old key.
func printReencrypted(out io.Writer, r ops.Reencrypted, complete bool) error {
	text := "moved %s to key %d\n"
	if !complete {
		text = "INCOMPLETE, keep the old key: moved %s to key %d\n"
	}
	if _, err := fmt.Fprintf(out, text, plural(r.Resealed, "value"), r.Key); err != nil {
		return err
	}
	if err := printCounts(out, r.Columns); err != nil || len(r.Unreadable) == 0 {
		return err
	}
	if _, err := fmt.Fprintf(out, "%s could not be opened:\n", plural(r.UnreadableCount(), "value")); err != nil {
		return err
	}
	if err := printCounts(out, r.Unreadable); err != nil || len(r.UnreadableRows) == 0 {
		return err
	}
	if _, err := fmt.Fprintf(out, "in these rows:\n  %s\n", strings.Join(r.UnreadableRows, "\n  ")); err != nil {
		return err
	}
	if more := r.UnreadableCount() - len(r.UnreadableRows); more > 0 {
		if _, err := fmt.Fprintf(out, "  and %d more, not named\n", more); err != nil {
			return err
		}
	}
	return nil
}

// printCounts writes a count per column, in the columns' order.
func printCounts(out io.Writer, columns map[string]int) error {
	for _, column := range slices.Sorted(maps.Keys(columns)) {
		if _, err := fmt.Fprintf(out, "  %s: %d\n", column, columns[column]); err != nil {
			return err
		}
	}
	return nil
}

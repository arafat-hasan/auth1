package main

import (
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/arafat-hasan/auth1/internal/adapters/keyring"
	"github.com/arafat-hasan/auth1/internal/adapters/postgres"
	"github.com/arafat-hasan/auth1/internal/ops"
)

// newKeysCmd builds "auth1 keys": the operator commands on the signing keys (TDD-04 §5.3).
func newKeysCmd(environ func() []string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "keys",
		Short: "List the signing keys, or let a new one sign without its wait",
		Long: "The keys are those of keys.keyring_file and the signing_keys table. " +
			"Every command is audited as --actor.",
	}
	withKeys := func(c *cobra.Command, run func(c *cobra.Command, args []string, k *ops.Keys, e operatorEnv) error) *cobra.Command {
		return operatorCmd(environ, c, noCheck, func(c *cobra.Command, args []string, e operatorEnv) error {
			f, err := keyring.Load(e.cfg.Keys.KeyringFile.Path())
			if err != nil {
				return err
			}
			file := make([]ops.FileKey, len(f.Keys))
			for i, k := range f.Keys {
				file[i] = ops.FileKey{Kid: k.Kid, Alg: k.Alg, State: string(k.State)}
			}
			k, err := ops.NewKeys(postgres.NewSigningKeys(e.db), e.uow, e.audit, file, e.cfg.Keys.MinPublishBeforeUse)
			if err != nil {
				return err
			}
			return run(c, args, k, e)
		})
	}
	list := withKeys(&cobra.Command{
		Use:   "list",
		Short: "List the signing keys and when each was published",
		Args:  cobra.NoArgs,
	}, func(c *cobra.Command, _ []string, k *ops.Keys, e operatorEnv) error {
		keys, err := k.List(c.Context(), e.actor)
		if err != nil {
			return err
		}
		return printKeys(c.OutOrStdout(), keys)
	})
	force := withKeys(&cobra.Command{
		Use:   "force-activate <kid>",
		Short: "Let a key sign without waiting keys.min_publish_before_use",
		Long: "For a compromised signing key: the keyring file's active (or next) key signs without the " +
			"rest of its wait, from each replica's next check of the keyring, at most 30 s later. " +
			"Consumers that cached the JWKS refuse its tokens until they fetch it again. " +
			"Give a kid that starts with a hyphen last, after \"--\".",
		Args: cobra.ExactArgs(1),
	}, func(c *cobra.Command, args []string, k *ops.Keys, e operatorEnv) error {
		changed, err := k.ForceActivate(c.Context(), e.actor, args[0])
		if err != nil {
			return err
		}
		text := "%s may sign now: each replica follows at its next check of the keyring, once the key is its file's active one\n"
		if !changed {
			text = "%s had waited long enough already: nothing changed\n"
		}
		_, err = fmt.Fprintf(c.OutOrStdout(), text, args[0])
		return err
	})
	cmd.AddCommand(list, force)
	return cmd
}

// printKeys writes the keys as a table.
func printKeys(out io.Writer, keys []ops.KeyStatus) error {
	at := func(t *time.Time) string {
		if t == nil {
			return "-"
		}
		return t.UTC().Format(time.RFC3339)
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(w, "KID\tALG\tSTATE\tWAIT\tPUBLISHED\tLAST SIGNED\tRETIRED"); err != nil {
		return err
	}
	for _, k := range keys {
		state, wait := k.State, "-"
		if state == "" {
			state = "not in file"
		}
		published, signed, retired := "-", "-", "-"
		if p := k.Published; p != nil {
			published, signed, retired = at(&p.FirstPublishedAt), at(p.ActivatedAt), at(p.RetiredAt)
			if wait = "over"; !p.Waited {
				wait = "waiting"
			}
		}
		if _, err := fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", k.Kid, k.Alg, state, wait, published, signed, retired); err != nil {
			return err
		}
	}
	return w.Flush()
}

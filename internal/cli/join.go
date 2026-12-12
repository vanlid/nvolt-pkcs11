package cli

import (
	"github.com/spf13/cobra"
)

var joinCmd = &cobra.Command{
	Use:   "join [org/repo]",
	Short: "Join an existing vault",
	Long: `Register this machine to an existing pqvolt vault.

For local mode (vault in current directory):
  pqvolt join

For global mode (shared vault repository):
  pqvolt join org/repo
  pqvolt join --repo org/repo

This command:
1. Generates a keypair for this machine (if not already present)
2. Registers the machine's public key to the vault
3. In global mode: clones the repository to ~/.nvolt/orgs/org/repo

With --pkcs11, the vault is checked for the on-card key before a machine
ID is chosen: a key the vault already lists keeps that machine's ID, and
if taking it over fails nothing is left behind (re-run join to retry).

If the local vault (./.nvolt) already lists this machine's key under
another machine (the same hardware key on a new computer), pqvolt asks
before taking over that identity; --adopt-identity answers yes (CI).

After joining, you'll need someone with push access to grant you
access to specific environments using:
  pqvolt machine grant <your-machine-id> -e <environment>`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		// Get repo from flag or positional argument
		repo, _ := cmd.Flags().GetString("repo")

		// If positional arg provided, use it as repo
		if len(args) > 0 {
			repo = args[0]
		}

		opts, err := pkcs11OptsFromFlags(cmd)
		if err != nil {
			return err
		}

		// Call the same init logic
		return runInit(repo, opts, initOptsFromFlags(cmd))
	},
}

func init() {
	joinCmd.Flags().StringP("repo", "r", "", "Git repository URL (org/repo format)")
	addAdoptIdentityFlag(joinCmd)
	addSignedInitFlags(joinCmd)
	addPKCS11EnrollFlags(joinCmd)
	rootCmd.AddCommand(joinCmd)
}

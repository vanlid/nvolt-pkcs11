package cli

import (
	"fmt"
	"strings"

	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/spf13/cobra"
)

var vaultAcceptRewriteYes bool

var vaultAcceptRewriteCmd = &cobra.Command{
	Use:   "accept-rewrite",
	Short: "Accept an intended rewrite of the vault's git history",
	Long: `pqvolt refuses a remote branch that no longer contains commits this machine
already pulled (force push, reset, rewind). If the rewrite was intended, this
command shows the commits that disappeared and the local changes that will be
discarded, asks for confirmation, then follows the new history.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultAcceptRewrite(vaultAcceptRewriteYes)
	},
}

func runVaultAcceptRewrite(yes bool) error {
	vaultPath, err := findVaultPath()
	if err != nil {
		return err
	}
	if !vault.IsGlobalMode(vaultPath) {
		return fmt.Errorf("project vaults follow your own git; there is nothing to accept")
	}
	repoPath := vault.GetRepoPathFromVault(vaultPath)
	info, err := git.RewriteStatus(repoPath)
	if err != nil {
		return err
	}
	if !info.Rewritten {
		fmt.Println("history not rewritten; nothing to accept")
		return nil
	}
	fmt.Printf("The remote branch %s was rewritten.\n  seen:   %s\n  remote: %s\n", info.Branch, info.Seen, info.Remote)
	if len(info.Dropped) > 0 {
		fmt.Println("Commits that disappeared:")
		for _, d := range info.Dropped {
			fmt.Println("  " + d)
		}
	}
	if info.LocalChanges > 0 {
		fmt.Printf("%d local changes not pushed will be discarded\n", info.LocalChanges)
	}
	if !yes {
		fmt.Print("Accept the rewritten history? [y/N]: ")
		var answer string
		_, _ = fmt.Scanln(&answer)
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			return fmt.Errorf("not accepted; nothing changed")
		}
	}
	if err := git.AcceptRewrite(repoPath, info.Remote); err != nil {
		return err
	}
	fmt.Printf("Now following the rewritten history of %s\n", info.Branch)
	return nil
}

func init() {
	vaultAcceptRewriteCmd.Flags().BoolVar(&vaultAcceptRewriteYes, "yes", false, "Accept without asking")
}

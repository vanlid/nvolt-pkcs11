package cli

import (
	"fmt"
	"strings"

	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/ui"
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
discarded, asks for confirmation, then follows the new history.

In a project vault (.nvolt in your own repo) pqvolt runs no git: it checks
the default branch as your git last fetched it (origin/HEAD, else origin/main
or origin/master). Following a rewrite with git pull or reset does not accept
it; this command does, and there it only records the new history as seen:
your branches, commits and files are left as they are.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultAcceptRewrite(vaultAcceptRewriteYes)
	},
}

// runVaultAcceptRewrite looks at the cwd's project vault and every org vault
// under ~/.nvolt/orgs (the refusal can come from any of them: machine upgrade
// pulls them all, also from a project dir with its own .nvolt) and offers
// each rewritten one.
func runVaultAcceptRewrite(yes bool) error {
	cands, err := candidateVaultsUnchecked()
	if err != nil {
		return err
	}
	var repos []string
	for _, v := range cands {
		if v.global {
			repos = append(repos, v.repoPath)
		}
	}
	local, hasLocal := vault.FindLocalVault()
	if len(repos) == 0 && !hasLocal {
		return fmt.Errorf("vault not found. Run 'pqvolt init' first")
	}
	rewritten := 0
	var failed []string
	if hasLocal {
		dir := vault.GetRepoPathFromVault(local)
		info, found, err := git.ProjectRewriteStatus(dir)
		switch {
		case err != nil:
			ui.Warning("%s: %v", dir, err)
			failed = append(failed, dir)
		case found && info.Rewritten:
			rewritten++
			if err := acceptProject(dir, info, yes); err != nil {
				return err
			}
		}
	}
	for _, repoPath := range repos {
		if has, err := git.HasRemoteBranches(repoPath); err == nil && !has {
			continue // nothing pushed yet: nothing to compare
		}
		info, err := git.RewriteStatus(repoPath)
		if err != nil {
			ui.Warning("%s: %v", repoPath, err)
			failed = append(failed, repoPath)
			continue
		}
		if !info.Rewritten {
			continue
		}
		rewritten++
		if err := acceptOne(repoPath, info, yes); err != nil {
			return err
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("could not check %s", strings.Join(failed, ", "))
	}
	if rewritten == 0 {
		fmt.Println("history not rewritten; nothing to accept")
	}
	return nil
}

func acceptOne(repoPath string, info git.RewriteInfo, yes bool) error {
	fmt.Printf("The remote branch %s of %s was rewritten.\n  seen:   %s\n  remote: %s\n", info.Branch, repoPath, info.Seen, info.Remote)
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

// acceptProject is accept-rewrite for a project vault: show what
// disappeared from the default branch, ask, then move the mark only.
func acceptProject(dir string, info git.RewriteInfo, yes bool) error {
	fmt.Printf("The remote branch origin/%s of %s was rewritten.\n  seen:   %s\n  remote: %s\n", info.Branch, dir, info.Seen, info.Remote)
	if len(info.Dropped) > 0 {
		fmt.Println("Commits that disappeared:")
		for _, d := range info.Dropped {
			fmt.Println("  " + d)
		}
	}
	fmt.Println("This only records the new history as seen; your branches, commits and files stay as they are.")
	if !yes {
		fmt.Print("Accept the rewritten history? [y/N]: ")
		var answer string
		_, _ = fmt.Scanln(&answer)
		if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
			return fmt.Errorf("not accepted; nothing changed")
		}
	}
	if err := git.ProjectAcceptRewrite(dir, info.Remote); err != nil {
		return err
	}
	fmt.Printf("Now following the rewritten history of origin/%s\n", info.Branch)
	return nil
}

// checkProjectHistory is S0 for a project vault (org vaults are checked by
// their pull): see git.CheckProjectHistory.
func checkProjectHistory(vaultPath string) error {
	if vault.IsGlobalMode(vaultPath) {
		return nil
	}
	return git.CheckProjectHistory(vault.GetRepoPathFromVault(vaultPath))
}

func init() {
	vaultAcceptRewriteCmd.Flags().BoolVar(&vaultAcceptRewriteYes, "yes", false, "Accept without asking")
}

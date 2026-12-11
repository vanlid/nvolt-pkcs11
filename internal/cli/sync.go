package cli

import (
	"fmt"
	"os"

	"github.com/iluxav/nvolt/internal/config"
	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/spf13/cobra"
)

var syncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Re-wrap or rotate master keys",
	Long: `Synchronize and re-wrap keys for all machines in a specific environment.

Use --rotate to generate a new master key and re-encrypt all secrets.

Examples:
  pqvolt sync                    # Re-wrap existing keys for default environment
  pqvolt sync -e production      # Re-wrap keys for production environment
  pqvolt sync --rotate           # Rotate master key for default environment
  pqvolt sync -e prod --rotate   # Rotate master key for production environment`,
	RunE: func(cmd *cobra.Command, args []string) error {
		rotate, _ := cmd.Flags().GetBool("rotate")
		environment, _ := cmd.Flags().GetString("env")
		autoGrant, _ := cmd.Flags().GetBool("auto-grant")
		return runSync(rotate, environment, autoGrant)
	},
}

func runSync(rotate bool, environment string, autoGrant bool) (err error) {
	// Ensure machine is initialized
	if err := EnsureMachineInitialized(); err != nil {
		return err
	}

	// Find vault path
	vaultPath, err := findVaultPath()
	if err != nil {
		return err
	}

	// Pull latest changes in global mode BEFORE doing any work
	// This ensures we have the latest machine keys from other machines
	if vault.IsGlobalMode(vaultPath) {
		repoPath := vault.GetRepoPathFromVault(vaultPath)
		ui.Step("Pulling latest changes from repository")
		if err := git.SafePull(repoPath); err != nil {
			return fmt.Errorf("failed to pull latest changes: %w", err)
		}
		ui.Success("Repository up to date")
	}

	if err := checkProjectHistory(vaultPath); err != nil {
		return err
	}

	// Get current machine info
	machineInfo, err := vault.LoadMachineInfo()
	if err != nil {
		return fmt.Errorf("failed to load machine info: %w", err)
	}

	// Detect project name in global mode
	var project string
	if vault.IsGlobalMode(vaultPath) {
		cwd, err := os.Getwd()
		if err != nil {
			return fmt.Errorf("failed to get current directory: %w", err)
		}
		detectedProject, _, err := config.GetProjectName(cwd, "")
		if err != nil {
			return fmt.Errorf("failed to detect project name: %w", err)
		}
		project = detectedProject
	}

	paths := vault.GetVaultPaths(vaultPath, project)
	if sc, err := openSigned(vaultPath, project); err != nil {
		return err
	} else if sc != nil {
		defer sc.close()
		return syncSigned(sc, rotate, environment, autoGrant, project)
	}
	if err := vault.CoreVault(paths).CheckNoRotationLeftovers(); err != nil {
		return err
	}
	if err := checkOwnPQPublished(paths); err != nil {
		return err
	}

	var masterKey []byte

	// Load this machine's decrypter once; reused by whichever branch below
	// unwraps the existing master key (rotate re-encrypts, else re-wraps).
	ck, closeDec, err := loadClassicalKey()
	if err != nil {
		return fmt.Errorf("failed to load machine key: %w", err)
	}
	defer func() { _ = closeDec() }()
	pq, err := loadPQKey()
	if err != nil {
		return fmt.Errorf("failed to load machine pq key: %w", err)
	}

	// Refuse before anything changes: --rotate re-encrypts the secrets before
	// wrapping, so a wrap refused afterwards (vault policy hybrid and a
	// machine without pq, see `pqvolt machine upgrade`) would leave them under
	// a key no machine holds.
	if err := vault.PreflightWrapMasterKeyForMachines(paths, environment, machineInfo.ID, autoGrant); err != nil {
		return fmt.Errorf("cannot wrap the master key, nothing changed: %w", err)
	}

	// Org vaults: any failure from here on (a write, the commit or the push)
	// puts the repo back on its previous commit, like `pqvolt rotate`, and
	// deletes the files created since (git.Checkpoint), so the new untracked
	// wraps of machines granted by --auto-grant go too (rc2 item 25 E).
	if vault.IsGlobalMode(vaultPath) {
		repoPath := vault.GetRepoPathFromVault(vaultPath)
		cp, herr := git.NewCheckpoint(repoPath)
		if herr != nil {
			return herr
		}
		defer func() {
			if err == nil {
				return
			}
			if rerr := cp.Rollback(); rerr != nil {
				err = fmt.Errorf("%w (rollback failed: %v)", err, rerr)
			}
		}()
	}

	if rotate {
		ui.Step("%s", fmt.Sprintf("Rotating master key for environment '%s'", ui.Cyan(environment)))

		// Load existing master key first to re-encrypt secrets
		oldMasterKey, err := vault.UnwrapMasterKey(paths, environment, ck, pq)
		if err != nil {
			return fmt.Errorf("failed to unwrap old master key: %w", err)
		}
		defer crypto.ZeroBytes(oldMasterKey)

		// Generate new master key
		masterKey, err = crypto.GenerateAESKey()
		if err != nil {
			return fmt.Errorf("failed to generate new master key: %w", err)
		}

		// Re-encrypt every secret and rewrap the new key for every machine
		// that has access, all computed in memory before anything is written
		// (shared with `pqvolt rotate`). Machines without access are offered
		// the new key below, as before.
		err = vault.CoreVault(paths).Rotate(environment, oldMasterKey, masterKey, machineInfo.ID)
		if err != nil {
			return fmt.Errorf("failed to rotate master key (nothing changed): %w", err)
		}

		ui.Success("Generated new master key and re-encrypted all secrets")
	} else {
		ui.Step("%s", fmt.Sprintf("Re-wrapping master key for environment '%s'", ui.Cyan(environment)))

		// Load existing master key
		masterKey, err = vault.UnwrapMasterKey(paths, environment, ck, pq)
		if err != nil {
			return fmt.Errorf("failed to unwrap master key: %w", err)
		}

		ui.Success("Loaded existing master key")
	}
	defer func() { crypto.ZeroBytes(masterKey) }()

	// Wrap master key for all machines
	if autoGrant {
		ui.Step("Wrapping master key for all machines (auto-granting access)")
	} else {
		ui.Step("Wrapping master key for machines")
	}
	if err := vault.WrapMasterKeyForMachines(paths, environment, masterKey, machineInfo.ID, autoGrant); err != nil {
		return fmt.Errorf("failed to wrap master key: %w", err)
	}

	// List machines to show what was done
	machines, err := vault.ListMachines(paths)
	if err != nil {
		return fmt.Errorf("failed to list machines: %w", err)
	}

	// Auto-commit and push in global mode
	if vault.IsGlobalMode(vaultPath) {
		repoPath := vault.GetRepoPathFromVault(vaultPath)
		ui.Step("Committing and pushing changes to repository")

		// Generate commit message
		var commitMsg string
		if rotate {
			commitMsg = "Rotate master key and re-encrypt all secrets"
		} else {
			commitMsg = "Re-wrap master key for all machines"
		}

		// Commit the project dir and the root machines/ (no .nvolt in org
		// vaults), like push and rotate.
		if err := git.CommitAndPush(repoPath, commitMsg, project, vault.MachinesDir); err != nil {
			return fmt.Errorf("failed to commit and push changes (local changes rolled back): %w", err)
		}

		ui.Success("Changes committed and pushed")
	}

	ui.Success("%s", fmt.Sprintf("Master key wrapped for %d machine(s)", len(machines)))
	for _, m := range machines {
		ui.Substep(fmt.Sprintf("%s (%s)", ui.Cyan(m.ID), ui.Gray(m.Hostname)))
	}

	if rotate {
		fmt.Println()
		ui.Info(ui.Yellow("Note: ") + "The master key has been rotated. All machines can now decrypt secrets with the new key.")
	} else {
		fmt.Println()
		ui.Info(ui.Yellow("Note: ") + "All machines now have access to decrypt secrets.")
	}

	return nil
}

func init() {
	syncCmd.Flags().Bool("rotate", false, "Rotate the master key")
	syncCmd.Flags().StringP("env", "e", "default", "Environment name")
	syncCmd.Flags().Bool("auto-grant", false, "Automatically grant access to all machines without prompting")
	rootCmd.AddCommand(syncCmd)
}

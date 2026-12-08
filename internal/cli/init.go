package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/spf13/cobra"
)

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Initialize pqvolt vault and machine keys",
	Long: `Initialize a new pqvolt vault and generate machine keypair if needed.

Local mode (current directory):
  pqvolt init

Global mode (dedicated GitHub repo):
  pqvolt init --repo org/repo

This command will:
- Generate an RSA/Ed25519 keypair for this machine (if not exists)
- Create .nvolt/ directory structure
- Clone the repo (if --repo provided) into ~/.nvolt/orgs/`,
	RunE: func(cmd *cobra.Command, args []string) error {
		repo, _ := cmd.Flags().GetString("repo")

		opts, err := pkcs11OptsFromFlags(cmd)
		if err != nil {
			return err
		}

		return runInit(repo, opts)
	},
}

// pkcs11EnrollOpts carries the --pkcs11 enrollment parameters for init/join.
// A nil *pkcs11EnrollOpts means --pkcs11 was not set (default software path).
//
// It holds the RAW, UNRESOLVED flag values. Module/URI resolution
// (resolveEnrollTarget, which may prompt for a module/token/key) is deferred to
// ensurePKCS11MachineInitialized's enroll branch: re-running init/join on an
// already-enrolled machine reuses the existing identity WITHOUT resolving —
// otherwise the user was asked to pick a module that is never used.
type pkcs11EnrollOpts struct {
	flagModule string
	flagURI    string
	pinMode    string
}

// addPKCS11EnrollFlags registers the shared --pkcs11/--pkcs11-module/
// --pkcs11-uri/--pkcs11-pin-mode flags on init and join. The flag names
// deliberately match the `pqvolt pkcs11` subcommands so a given option reads
// the same on every command.
// There is intentionally no --force here: re-running init on an already-enrolled
// PKCS#11 machine is idempotent, and replacing a software identity with a
// hardware one (or vice versa) is done explicitly via `pqvolt rebind --pkcs11`.
func addPKCS11EnrollFlags(cmd *cobra.Command) {
	cmd.Flags().Bool("pkcs11", false, "Back this machine's identity with a PKCS#11 token instead of a software keypair")
	cmd.Flags().String("pkcs11-module", "", "Path to PKCS#11 module (.so) (with --pkcs11); autodetected if omitted")
	cmd.Flags().String("pkcs11-uri", "", "PKCS#11 URI of the key to enroll: RSA or EC, the key already on the token (with --pkcs11)")
	cmd.Flags().String("pkcs11-pin-mode", "prompt", "How to obtain the PIN: prompt, env, or none (with --pkcs11)")
}

// pkcs11OptsFromFlags returns the enrollment options when --pkcs11 is set, or
// nil when it is not (unchanged software init/join). It only CAPTURES the raw
// flag values; it deliberately does NOT resolve the module/URI here. Resolution
// (which can prompt for a module/token/key) is deferred to
// ensurePKCS11MachineInitialized and runs only when a fresh enrollment is
// actually needed — so re-running init/join on an already-enrolled machine
// reuses the existing identity without ever prompting.
func pkcs11OptsFromFlags(cmd *cobra.Command) (*pkcs11EnrollOpts, error) {
	usePKCS11, _ := cmd.Flags().GetBool("pkcs11")
	if !usePKCS11 {
		return nil, nil
	}
	flagModule, _ := cmd.Flags().GetString("pkcs11-module")
	flagURI, _ := cmd.Flags().GetString("pkcs11-uri")
	pinMode, _ := cmd.Flags().GetString("pkcs11-pin-mode")
	return &pkcs11EnrollOpts{flagModule: flagModule, flagURI: flagURI, pinMode: pinMode}, nil
}

func runInit(repoSpec string, pkcs11Opts *pkcs11EnrollOpts) error {
	ui.PrintBanner("Initializing pqvolt vault...")

	// Local mode puts the vault in ./.nvolt: refuse before anything is
	// created when that is the config home (init/join run in $HOME).
	if repoSpec == "" {
		if err := refuseConfigHomeAsLocalVault(); err != nil {
			return err
		}
	}

	// Step 1: Establish this machine's identity.
	//
	// --pkcs11 enrolls the on-card key as the identity (writing machine-info.json
	// with NO software private key on disk). This must NOT fall through to
	// EnsureMachineInitialized: that path keys off IsMachineInitialized(), which
	// requires a software private_key.pem — absent by design for a hardware-backed
	// machine — and would wrongly re-prompt to generate a software keypair.
	// The default (software) path is unchanged.
	//
	// A fresh --pkcs11 enrollment stays pending (nothing named or saved)
	// until the vault step has checked whether the vault already lists the
	// key (settleIdentity): then that identity is adopted and its ID is the
	// only one printed, and a refused adoption leaves nothing behind.
	var pending *pendingMachine
	if pkcs11Opts != nil {
		var err error
		if pending, err = ensurePKCS11MachineInitialized(pkcs11Opts); err != nil {
			return err
		}
	} else {
		ui.Step("Checking machine keypair")
		if err := EnsureMachineInitialized(); err != nil {
			return fmt.Errorf("failed to initialize machine: %w", err)
		}
	}

	if pending == nil {
		machineInfo, err := vault.LoadMachineInfo()
		if err != nil {
			return fmt.Errorf("failed to load machine info: %w", err)
		}
		printMachineReady(machineInfo)
	}

	// Step 2: Determine mode (Local or Global) and initialize vault
	if repoSpec != "" {
		return initGlobalMode(repoSpec, pending)
	}

	return initLocalModeFor(pending)
}

// refuseConfigHomeAsLocalVault refuses local-mode init/join when ./.nvolt is
// a config home (rc2 home .nvolt finding): the vault would be written into
// ~/.nvolt itself.
func refuseConfigHomeAsLocalVault() error {
	local, err := vault.GetLocalVaultPath()
	if err != nil {
		return fmt.Errorf("failed to get local vault path: %w", err)
	}
	if vault.IsConfigHomeDir(local) {
		return fmt.Errorf("%s is pqvolt's configuration directory, not a project vault; run this in a project directory, or use a shared vault: pqvolt join org/repo", local)
	}
	return nil
}

// initLocalMode runs local-mode init/join for this machine's existing
// identity.
func initLocalMode() error { return initLocalModeFor(nil) }

// initLocalModeFor is local-mode init/join; pending is a fresh enrollment
// still to be settled against the vault (nil: the existing identity).
func initLocalModeFor(pending *pendingMachine) (err error) {
	settled := pending == nil
	defer func() {
		if err != nil && !settled {
			pending.discard()
		}
	}()
	ui.PrintModeInfo("Local")

	if err := refuseConfigHomeAsLocalVault(); err != nil {
		return err
	}
	vaultPath, err := vault.GetLocalVaultPath()
	if err != nil {
		return fmt.Errorf("failed to get local vault path: %w", err)
	}

	// Check if vault already exists
	vaultExists := vault.IsVaultInitialized(vaultPath)
	if vaultExists {
		ui.Success("Vault already initialized")
		ui.Substep(ui.Gray(vaultPath))

		// Check if current machine is already in the vault
		paths := vault.GetVaultPaths(vaultPath, "")
		machineInfo, _, err := settleIdentity(paths, pending, true)
		if err != nil {
			return err
		}
		settled = true
		machinePath := paths.GetMachineInfoPath(machineInfo.ID)
		if vault.FileExists(machinePath) {
			ui.Success("Machine already registered in vault")
		} else {
			// Add current machine to existing vault
			if err := vault.AddMachineToVault(paths, machineInfo); err != nil {
				return fmt.Errorf("failed to add machine to vault: %w", err)
			}
			ui.Success("Machine added to vault")
		}

		ui.Section("Next steps:")
		ui.PrintBasicUsage()
		return nil
	}

	// A new vault knows no key: a pending enrollment is a new identity.
	machineInfo, _, err := settleIdentity(nil, pending, true)
	if err != nil {
		return err
	}
	settled = true

	// Initialize vault directory
	ui.Step("Creating vault directory")
	if err := vault.InitializeVaultDirectory(vaultPath); err != nil {
		return fmt.Errorf("failed to initialize vault directory: %w", err)
	}

	// Add current machine to vault
	paths := vault.GetVaultPaths(vaultPath, "")
	if err := vault.AddMachineToVault(paths, machineInfo); err != nil {
		return fmt.Errorf("failed to add machine to vault: %w", err)
	}

	ui.Success("Vault initialized")
	ui.Substep(ui.Gray(vaultPath))
	ui.Section("Next steps:")
	ui.PrintBasicUsage()

	return nil
}

// initGlobalMode is global-mode init/join; pending is a fresh enrollment
// still to be settled against the vault (nil: the existing identity).
func initGlobalMode(repoSpec string, pending *pendingMachine) (err error) {
	settled := pending == nil
	var cloned string // the clone this run made, removed with a pending identity
	defer func() {
		if err != nil && !settled {
			if cloned != "" {
				pending.discard(cloned)
			} else {
				pending.discard()
			}
		}
	}()
	ui.PrintModeInfo("Global")

	// Check if git is available
	if !git.IsGitAvailable() {
		return fmt.Errorf("git is not available in PATH")
	}

	// Parse repository
	org, repo, err := git.GetRepoPath(repoSpec)
	if err != nil {
		return err
	}

	ui.PrintDetected("Repository", fmt.Sprintf("%s/%s", org, repo))

	// Get home paths
	homePaths, err := vault.GetHomePaths()
	if err != nil {
		return err
	}

	// Determine repo root path (no .nvolt subdirectory in global mode)
	repoPath := filepath.Join(homePaths.Orgs, org, repo)

	// Check if repository already exists
	repoExists := git.IsGitRepo(repoPath)
	if repoExists {
		ui.Success("Repository already cloned")
		ui.Substep(ui.Gray(repoPath))

		// Check if machines directory exists
		machinesDir := filepath.Join(repoPath, vault.MachinesDir)
		if !vault.FileExists(machinesDir) {
			// Initialize machines directory
			if err := os.MkdirAll(machinesDir, vault.DirPerm); err != nil {
				return fmt.Errorf("failed to create machines directory: %w", err)
			}
		}

		// Check if current machine is already registered (or registered
		// under another ID with this same key: adopt that identity)
		machineInfo, _, err := settleIdentity(vault.GetVaultPaths(repoPath, ""), pending, false)
		if err != nil {
			return err
		}
		settled = true
		machinePath := filepath.Join(machinesDir, fmt.Sprintf("%s.json", machineInfo.ID))
		machineExists := vault.FileExists(machinePath)

		machineAdded := false
		if machineExists {
			ui.Success("Machine already registered in vault")
		} else {
			// Add current machine (use empty project name for machines at root level)
			paths := vault.GetVaultPaths(repoPath, "")
			if err := vault.AddMachineToVault(paths, machineInfo); err != nil {
				return fmt.Errorf("failed to add machine to vault: %w", err)
			}
			machineAdded = true // reported after the commit and push succeeded
		}

		// Commit and push the machine if it is new, and also push a
		// registration an earlier run committed but could not push (an
		// older pqvolt kept the commit when the push was rejected; rc2
		// full test 10.M2): "already registered" alone would leave the
		// vault without this machine until some later push.
		hasChanges, err := git.HasUncommittedChanges(repoPath)
		unpushed, uerr := git.HasUnpushedCommits(repoPath)
		if (err == nil && hasChanges) || (uerr == nil && unpushed) {
			if hasChanges {
				ui.Step("Committing changes to repository")
			} else {
				ui.Step("Pushing local commits the vault does not have yet")
			}
			commitMsg := fmt.Sprintf("Add machine %s to vault", machineInfo.ID)
			if err := git.CommitAndPush(repoPath, commitMsg, "machines"); err != nil {
				return fmt.Errorf("failed to commit and push machine: %w", err)
			}
			ui.Success("Changes committed and pushed")
		}
		if machineAdded {
			ui.Success("Machine added to vault")
		}

		ui.Section("Next steps:")
		ui.PrintGlobalUsage()
		return nil
	}

	// Clone repository
	repoURL, err := git.ParseRepoURL(repoSpec)
	if err != nil {
		return err
	}

	ui.Step("Cloning repository")
	if !vault.FileExists(repoPath) {
		cloned = repoPath
	}
	if err := git.Clone(repoURL, repoPath); err != nil {
		return fmt.Errorf("failed to clone repository: %w", err)
	}

	ui.Success("Repository cloned")
	ui.Substep(ui.Gray(repoPath))

	// Initialize machines directory at repo root
	machinesDir := filepath.Join(repoPath, vault.MachinesDir)
	if err := os.MkdirAll(machinesDir, vault.DirPerm); err != nil {
		return fmt.Errorf("failed to create machines directory: %w", err)
	}

	// Add current machine to vault (use empty project name for machines at
	// root level), unless the vault already lists this key under another ID
	// (same hardware key on a new computer): then adopt that identity.
	paths := vault.GetVaultPaths(repoPath, "")
	machineInfo, adopted, err := settleIdentity(paths, pending, false)
	if err != nil {
		return err
	}
	settled = true
	if adopted || vault.FileExists(paths.GetMachineInfoPath(machineInfo.ID)) {
		ui.Success("Machine already registered in vault")
		ui.Success("Global vault joined")
		ui.Section("Next steps:")
		ui.PrintGlobalUsage()
		return nil
	}
	if err := vault.AddMachineToVault(paths, machineInfo); err != nil {
		return fmt.Errorf("failed to add machine to vault: %w", err)
	}

	// Commit and push the machine's public key to repository
	ui.Step("Committing machine to repository")
	commitMsg := fmt.Sprintf("Add machine %s to vault", machineInfo.ID)
	if err := git.CommitAndPush(repoPath, commitMsg, "machines"); err != nil {
		return fmt.Errorf("failed to commit and push machine: %w", err)
	}
	ui.Success("Machine committed and pushed")

	ui.Success("Global vault initialized")
	ui.Section("Next steps:")
	ui.PrintGlobalUsage()

	return nil
}

func init() {
	initCmd.Flags().StringP("repo", "r", "", "GitHub repository (org/repo) for global mode")
	addAdoptIdentityFlag(initCmd)
	addPKCS11EnrollFlags(initCmd)
	rootCmd.AddCommand(initCmd)
}

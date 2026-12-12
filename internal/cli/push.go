package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/iluxav/nvolt/internal/config"
	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/spf13/cobra"
)

var pushCmd = &cobra.Command{
	Use:   "push",
	Short: "Encrypt and push secrets to vault",
	Long: `Encrypt secrets from a .env file or command-line and store them in the vault.

Examples:
  pqvolt push -f .env
  pqvolt push -k FOO=bar -k BAZ=qux
  pqvolt push -f .env -k OVERRIDE=value
  pqvolt push -f .env.production -e production
  pqvolt push -f .env -p myproject -e staging`,
	RunE: func(cmd *cobra.Command, args []string) error {
		envFile, _ := cmd.Flags().GetString("file")
		environment, _ := cmd.Flags().GetString("env")
		project, _ := cmd.Flags().GetString("project")
		keyValues, _ := cmd.Flags().GetStringArray("key")
		dryRun, _ := cmd.Flags().GetBool("dry-run")

		return runPush(envFile, environment, project, keyValues, dryRun)
	},
}

func runPush(envFile, environment, project string, keyValues []string, dryRun bool) error {
	// Ensure machine is initialized
	if err := EnsureMachineInitialized(); err != nil {
		return err
	}

	if dryRun {
		ui.Warning("[DRY RUN] Simulating push operation")
	} else {
		ui.Step("Pushing secrets to vault")
	}

	// Find vault path
	vaultPath, err := findVaultPath()
	if err != nil {
		return err
	}

	// Determine project name and get vault paths
	if vault.IsGlobalMode(vaultPath) {
		repoPath := vault.GetRepoPathFromVault(vaultPath)

		// Pull latest changes BEFORE doing any work
		ui.Step("Pulling latest changes from repository")
		if err := git.SafePull(repoPath); err != nil {
			return fmt.Errorf("failed to pull latest changes: %w", err)
		}
		ui.Success("Repository up to date")

		// Detect or use provided project name
		if project == "" {
			cwd, err := os.Getwd()
			if err != nil {
				return fmt.Errorf("failed to get current directory: %w", err)
			}
			detectedProject, _, err := config.GetProjectName(cwd, "")
			if err != nil {
				return fmt.Errorf("failed to detect project name. Use -p flag to specify: %w", err)
			}
			project = detectedProject
			ui.PrintDetected("Project", project)
		}
	}

	if err := checkProjectHistory(vaultPath); err != nil {
		return err
	}

	// Get vault paths with unified logic (projectName is ignored in local mode)
	paths := vault.GetVaultPaths(vaultPath, project)

	sc, err := openSigned(vaultPath, project)
	if err != nil {
		return err
	}
	defer sc.close()

	// Never write (or commit) next to the staged files of an interrupted
	// `pqvolt rotate`: recovery needs them and they must not be pushed.
	if err := vault.CoreVault(paths).CheckNoRotationLeftovers(); err != nil {
		return err
	}
	if err := checkOwnPQPublished(paths); err != nil {
		return err
	}

	// Collect secrets from file and/or command line
	secrets := make(map[string]string)

	// Load from file if specified and exists
	if envFile != "" && vault.FileExists(envFile) {
		fileSecrets, err := vault.ParseEnvFile(envFile)
		if err != nil {
			return fmt.Errorf("failed to parse env file: %w", err)
		}
		ui.Info(fmt.Sprintf("Loaded %d secrets from %s", len(fileSecrets), ui.Cyan(envFile)))
		for k, v := range fileSecrets {
			secrets[k] = v
		}
	} else if envFile != "" && envFile != ".env" {
		// Only error if a specific file was requested
		return fmt.Errorf("file not found: %s", envFile)
	}

	// Add/override with command-line key=value pairs
	if len(keyValues) > 0 {
		kvSecrets, err := vault.ParseKeyValuePairs(keyValues)
		if err != nil {
			return fmt.Errorf("failed to parse key=value pairs: %w", err)
		}
		ui.Info(fmt.Sprintf("Adding %d secrets from command line", len(kvSecrets)))
		for k, v := range kvSecrets {
			secrets[k] = v
		}
	}

	if len(secrets) == 0 {
		return fmt.Errorf("no secrets to push. Use -f to specify a file or -k to add key=value pairs")
	}

	if sc != nil {
		return pushSigned(sc, project, environment, secrets, dryRun)
	}

	// Check if master key exists or generate new one
	masterKey, isNew, err := getOrCreateMasterKey(paths, environment)
	if err != nil {
		return err
	}
	// Ensure master key is cleared from memory when done
	defer crypto.ZeroBytes(masterKey)

	if isNew {
		ui.Success("Generated new master key")
	} else {
		ui.Success("Using existing master key")
	}

	// Get current machine info for GrantedBy
	machineInfo, err := vault.LoadMachineInfo()
	if err != nil {
		return fmt.Errorf("failed to load machine info: %w", err)
	}

	// Wrap master key for machines that already have access (and current machine)
	// Use 'pqvolt machine grant <machine-id>' to grant access to new machines
	if dryRun {
		// Same checks as the real wrap (policy, pq blocks), nothing written.
		if err := vault.PreflightWrapMasterKeyForMachines(paths, environment, machineInfo.ID, false); err != nil {
			return fmt.Errorf("failed to wrap master key: %w", err)
		}
		ui.Info(ui.Gray("  [DRY RUN] Would wrap master key for machines with access"))
	} else {
		ui.Step("Wrapping master key for machines with access")
		if err := vault.WrapMasterKeyForExistingMachines(paths, environment, masterKey, machineInfo.ID); err != nil {
			return fmt.Errorf("failed to wrap master key: %w", err)
		}
		ui.Success("Master key wrapped for machines with access")
	}

	// Encrypt and save each secret
	ui.Step("%s", fmt.Sprintf("Encrypting %d secrets for environment '%s'", len(secrets), ui.Cyan(environment)))
	for key, value := range secrets {
		encrypted, err := vault.EncryptSecret(masterKey, value)
		if err != nil {
			return fmt.Errorf("failed to encrypt secret %s: %w", key, err)
		}

		if !dryRun {
			if err := vault.SaveEncryptedSecret(paths, environment, key, encrypted); err != nil {
				return fmt.Errorf("failed to save secret %s: %w", key, err)
			}
		} else {
			ui.Info(ui.Gray(fmt.Sprintf("  [DRY RUN] Would save secret: %s", key)))
		}
	}

	// Auto-commit and push in global mode
	if vault.IsGlobalMode(vaultPath) && !dryRun {
		repoPath := vault.GetRepoPathFromVault(vaultPath)
		ui.Step("Committing and pushing changes to repository")

		// Generate commit message
		commitMsg := fmt.Sprintf("Update secrets for project '%s' environment '%s'", project, environment)

		// Commit and push project directory (not .nvolt which doesn't exist in global mode)
		if err := git.CommitAndPush(repoPath, commitMsg, project, "machines"); err != nil {
			return fmt.Errorf("failed to commit and push changes: %w", err)
		}

		ui.Success("Changes committed and pushed")
	} else if vault.IsGlobalMode(vaultPath) && dryRun {
		ui.Info(ui.Gray("\n[DRY RUN] Would commit and push changes to repository"))
	}

	ui.Success("%s", fmt.Sprintf("Successfully pushed %d secrets", len(secrets)))
	ui.PrintKeyValue("  Environment", ui.Cyan(environment))
	ui.PrintKeyValue("  Vault", ui.Gray(vaultPath))
	ui.Section("Secrets encrypted:")
	for key := range secrets {
		ui.Substep(key)
	}

	if dryRun {
		ui.Info(ui.Gray("\n[DRY RUN] No changes were made"))
	}

	return nil
}

// getOrCreateMasterKey gets the existing master key or creates a new one for
// the specified environment. "New environment" is decided BEFORE any key is
// loaded, from the files alone: this machine has no wrap, no registered
// machine has one and the env has no secrets. An env that exists without a
// wrap for this machine is refused (a new key would overwrite everyone's
// wrap and orphan the secrets). Errors from loading keys (a missing sealed
// seed or private key also wrap fs.ErrNotExist) or from unwrapping are always
// fatal for the same reason.
func getOrCreateMasterKey(paths *vault.Paths, environment string) ([]byte, bool, error) {
	machineID, err := vault.GetCurrentMachineID()
	if err != nil {
		return nil, false, fmt.Errorf("failed to get current machine ID: %w", err)
	}
	wp := paths.GetWrappedKeyPath(environment, machineID)
	if _, err := os.Stat(wp); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, false, fmt.Errorf("failed to check wrapped key %s: %w", wp, err)
		}
		exists, err := envExists(paths, environment)
		if err != nil {
			return nil, false, err
		}
		if exists {
			return nil, false, fmt.Errorf("no access to %s: the environment already exists but holds no wrap for this machine (%s); ask a machine with access to grant you: pqvolt machine grant %s -e %s", environment, machineID, machineID, environment)
		}
		masterKey, err := crypto.GenerateAESKey()
		if err != nil {
			return nil, false, fmt.Errorf("failed to generate master key: %w", err)
		}
		return masterKey, true, nil
	}

	masterKey, err := unwrapMasterKey(paths, environment)
	if err != nil {
		return nil, false, err
	}
	return masterKey, false, nil
}

// envExists reports whether environment already has a master key in use: a
// wrap of a registered machine, or any secret. Wrap files of machines no
// longer in machines/ do not count (nothing rewraps them).
func envExists(paths *vault.Paths, environment string) (bool, error) {
	secrets, err := os.ReadDir(paths.GetSecretsPath(environment))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("failed to read %s: %w", paths.GetSecretsPath(environment), err)
	}
	if len(secrets) > 0 {
		return true, nil
	}
	machines, err := vault.ListMachines(paths)
	if err != nil {
		return false, err
	}
	for _, m := range machines {
		if vault.FileExists(paths.GetWrappedKeyPath(environment, m.ID)) {
			return true, nil
		}
	}
	return false, nil
}

// unwrapMasterKey loads this machine's keys (software PEM key or PKCS#11
// token, plus the PQ key for v2 wraps) and unwraps the master key for the
// environment.
func unwrapMasterKey(paths *vault.Paths, environment string) ([]byte, error) {
	ck, closeDec, err := loadClassicalKey()
	if err != nil {
		return nil, fmt.Errorf("failed to load machine key: %w", err)
	}
	defer func() { _ = closeDec() }()
	pq, err := loadPQKey()
	if err != nil {
		return nil, fmt.Errorf("failed to load machine pq key: %w", err)
	}
	return vault.UnwrapMasterKey(paths, environment, ck, pq)
}

// loadClassicalKey loads this machine's classical key (RSA decrypter or
// P-256 Secure Enclave key) for vault.UnwrapMasterKey. A variable so tests can
// stand in a software P-256 key for the Secure Enclave.
var loadClassicalKey = keyprovider.LoadClassicalKey

// loadPQKey returns this machine's ML-KEM key (nil for a machine that was
// never upgraded) for vault.UnwrapMasterKey. It is lazy: the sealed seed is
// only unsealed when a v2 wrap is opened, so v1-only work never touches the
// sealer (e.g. a locked login keychain over ssh).
//
// A variable so tests can count how many keys a command loads (each one
// unseals at most once).
var loadPQKey = func() (hybrid.PQKey, error) {
	id, err := vault.GetCurrentMachineID()
	if err != nil {
		return nil, fmt.Errorf("failed to get current machine ID: %w", err)
	}
	return keyprovider.LazyPQKey(id)
}

func init() {
	pushCmd.Flags().StringP("file", "f", "", "Environment file to encrypt")
	pushCmd.Flags().StringP("env", "e", "default", "Environment name")
	pushCmd.Flags().StringP("project", "p", "", "Project name (auto-detected if not specified)")
	// StringArray, not StringSlice: a value is never split on commas (review
	// rc1 M11). Values given here are visible in the process list and shell
	// history: prefer -f for real secrets.
	pushCmd.Flags().StringArrayP("key", "k", []string{}, "KEY=value pair, one per -k (repeatable; commas stay in the value; visible in ps and shell history, prefer -f)")
	pushCmd.Flags().Bool("dry-run", false, "Show what would be done without making any changes")
	rootCmd.AddCommand(pushCmd)
}

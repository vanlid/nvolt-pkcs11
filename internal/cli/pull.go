package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/atomicfile"
	"github.com/iluxav/nvolt/pkg/core/dotenv"
	"github.com/spf13/cobra"
)

var pullCmd = &cobra.Command{
	Use:   "pull",
	Short: "Decrypt and pull secrets from vault",
	Long: `Decrypt secrets from the vault and output them in .env format.

Examples:
  pqvolt pull
  pqvolt pull -e production
  pqvolt pull -e staging -p myproject
  pqvolt pull -p db-connections -p file-storage  # Compose multiple projects
  pqvolt pull --write  # Write to .env file`,
	RunE: func(cmd *cobra.Command, args []string) error {
		environment, _ := cmd.Flags().GetString("env")
		projects, _ := cmd.Flags().GetStringSlice("project")
		write, _ := cmd.Flags().GetBool("write")

		return runPull(environment, projects, write)
	},
}

func runPull(environment string, projects []string, write bool) error {
	// Ensure machine is initialized
	if err := EnsureMachineInitialized(); err != nil {
		return err
	}

	ui.Step("Pulling secrets from vault")

	// Resolve projects to load
	projectsToLoad, err := resolveProjects(projects)
	if err != nil {
		return err
	}

	// Show which projects we're loading
	if len(projectsToLoad) > 1 {
		projectNames := make([]string, len(projectsToLoad))
		for i, p := range projectsToLoad {
			projectNames[i] = p.DisplayName
		}
		ui.Info(fmt.Sprintf("Loading projects: %s", ui.Cyan(strings.Join(projectNames, ", "))))
	} else if len(projectsToLoad) == 1 {
		ui.PrintDetected("Project", projectsToLoad[0].DisplayName)
	}

	// Pull git changes if in global mode (only once for the vault)
	if len(projectsToLoad) > 0 && vault.IsGlobalMode(projectsToLoad[0].VaultPath) {
		repoPath := vault.GetRepoPathFromVault(projectsToLoad[0].VaultPath)
		ui.Step("Pulling latest changes from repository")
		if err := git.SafePull(repoPath); err != nil {
			return fmt.Errorf("failed to pull from repository: %w", err)
		}
		ui.Success("Repository up to date")
	}

	for _, p := range projectsToLoad {
		if err := checkProjectHistory(p.VaultPath); err != nil {
			return err
		}
	}

	// Signed vaults (and the downgrade check of unsigned ones) first.
	signedCtxs, err := openSignedProjects(projectsToLoad)
	if err != nil {
		return err
	}

	// Load this machine's decrypter ONCE for the whole pull: for a PKCS#11
	// machine this opens a single token session (one PIN entry) reused across
	// every project's unwrap, rather than one session per project.
	ck, closeDec, err := loadClassicalKey()
	if err != nil {
		return fmt.Errorf("failed to load machine key: %w", err)
	}
	defer func() { _ = closeDec() }()
	pq, err := loadPQKey()
	if err != nil {
		return fmt.Errorf("failed to load machine pq key: %w", err)
	}

	// Load and merge secrets from all projects
	allSecrets := make(map[string]string)
	for i, projectInfo := range projectsToLoad {
		ui.Info(fmt.Sprintf("  Loading secrets from project: %s", ui.Cyan(projectInfo.DisplayName)))
		paths := vault.GetVaultPaths(projectInfo.VaultPath, projectInfo.ProjectName)

		if sc := signedCtxs[i]; sc != nil {
			// Signed vault: every file used is verified (spec 6); a
			// secret that does not verify fails the pull.
			got, err := signedSecrets(sc, environment, ck, pq)
			if err != nil {
				if skipLocalLayer(projectInfo, projects, err) {
					continue
				}
				return fmt.Errorf("project '%s': %w", projectInfo.DisplayName, err)
			}
			if len(got) == 0 {
				ui.Warning("%s", fmt.Sprintf("No secrets found for project '%s' in environment '%s'", projectInfo.DisplayName, environment))
			}
			for k, v := range got {
				allSecrets[k] = v
			}
			continue
		}

		// Unwrap master key for this project
		masterKey, err := vault.UnwrapMasterKey(paths, environment, ck, pq)
		if err != nil {
			if skipLocalLayer(projectInfo, projects, err) {
				continue
			}
			return fmt.Errorf("failed to unwrap master key for project '%s': %w\nMake sure you have pushed secrets first", projectInfo.DisplayName, err)
		}

		// Get list of secret files for this environment
		secretsDir := paths.GetSecretsPath(environment)
		secretFiles, err := vault.ListFiles(secretsDir)
		if err != nil {
			crypto.ZeroBytes(masterKey)
			return fmt.Errorf("failed to list secrets for project '%s': %w", projectInfo.DisplayName, err)
		}

		if len(secretFiles) == 0 {
			crypto.ZeroBytes(masterKey)
			ui.Warning("%s", fmt.Sprintf("No secrets found for project '%s' in environment '%s'", projectInfo.DisplayName, environment))
			continue
		}

		// Decrypt all secrets from this project
		for _, secretFile := range secretFiles {
			// Extract key name from filename (remove .enc.json)
			filename := filepath.Base(secretFile)
			if !filepath.IsAbs(secretFile) {
				secretFile = filepath.Join(secretsDir, filename)
			}

			// Get key name
			key := filename
			if len(key) > 9 && key[len(key)-9:] == ".enc.json" {
				key = key[:len(key)-9]
			}

			// Load and decrypt secret
			encrypted, err := vault.LoadEncryptedSecret(paths, environment, key)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Failed to load secret %s from project %s: %v\n", key, projectInfo.DisplayName, err)
				continue
			}

			value, err := vault.DecryptSecret(masterKey, encrypted)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Warning: Failed to decrypt secret %s from project %s: %v\n", key, projectInfo.DisplayName, err)
				continue
			}

			// Merge into allSecrets (last one wins on conflicts)
			allSecrets[key] = value
		}

		// Clear master key from memory
		crypto.ZeroBytes(masterKey)
	}

	if len(allSecrets) == 0 {
		return fmt.Errorf("no secrets could be decrypted from any project")
	}

	ui.Success("%s", fmt.Sprintf("Decrypted %d secrets from environment '%s'", len(allSecrets), ui.Cyan(environment)))

	// Key names that are no .env key name (a hostile or old file name such
	// as "X$(cmd)") are left out with a warning, never written (review rc1
	// M7). Values are single-quoted by the shared formatter: safe to source.
	for k := range allSecrets {
		if !dotenv.ValidKey(k) {
			ui.Warning("%s", fmt.Sprintf("Skipping secret %q: not a valid .env key name (letters, digits, '_', '.', '-')", k))
			delete(allSecrets, k)
		}
	}
	output, err := vault.FormatEnvOutput(allSecrets)
	if err != nil {
		return err
	}

	if write {
		// Write to .env file
		envFile := ".env"
		if environment != "default" {
			envFile = fmt.Sprintf(".env.%s", environment)
		}
		if err := writeEnvFile(envFile, output); err != nil {
			return err
		}
		ui.Success("%s", fmt.Sprintf("Written to %s", ui.Cyan(envFile)))
	} else {
		// Print to stdout, in the same format as --write.
		ui.Section("Secrets:")
		fmt.Print(output)
	}

	return nil
}

// writeEnvFile writes the pulled secrets to envFile with mode 0600. A
// symbolic link (or anything but a regular file) there is refused: a cloned
// repo could ship .env as a link to a tracked or world-readable file. The
// file is replaced atomically, so an existing file's looser mode does not
// stay (review rc1 M10).
func writeEnvFile(envFile, output string) error {
	if fi, err := os.Lstat(envFile); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link: not writing secrets through it (remove the link first)", envFile)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file: not writing secrets there", envFile)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to check %s: %w", envFile, err)
	}
	if err := atomicfile.Write(envFile, []byte(output), 0o600, 0o700); err != nil {
		return fmt.Errorf("failed to write .env file: %w", err)
	}
	return nil
}

// skipLocalLayer reports whether a failed unwrap may be skipped, with a
// warning: the cwd's local vault (./.nvolt) is only the base layer when -p
// names projects, so it must not abort loading them (rc2 home .nvolt
// finding). Without -p the local vault is what was asked for: no skip.
func skipLocalLayer(p ProjectResolvedInfo, named []string, err error) bool {
	if !p.Local || len(named) == 0 {
		return false
	}
	ui.Warning("%s", fmt.Sprintf("Skipping the local vault %s: %v", p.VaultPath, err))
	return true
}

func init() {
	pullCmd.Flags().StringP("env", "e", "default", "Environment name")
	pullCmd.Flags().StringSliceP("project", "p", []string{}, "Project name(s) - can be specified multiple times for composition")
	pullCmd.Flags().BoolP("write", "w", false, "Write output to .env file")
	rootCmd.AddCommand(pullCmd)
}

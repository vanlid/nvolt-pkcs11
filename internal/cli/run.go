package cli

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/spf13/cobra"
)

var runCmd = &cobra.Command{
	Use:   "run [command]",
	Short: "Run a command with decrypted secrets as environment variables",
	Long: `Load decrypted secrets into environment and execute a command.

Examples:
  pqvolt run npm start
  pqvolt run -e production ./app
  pqvolt run -p db-connections -p file-storage node index.js  # Compose multiple projects
  pqvolt run -c "go test ./..."

-c runs the string through "sh -c", on Windows too: there it needs sh on PATH
(Git for Windows, MSYS2) and %VAR% is not expanded by sh. Without sh, pass the
command as arguments instead, for example: pqvolt run cmd /c echo %REH%

The command does not inherit pqvolt's own credentials: NVOLT_SSH_KEY_PASSPHRASE
and NVOLT_PKCS11_PIN (and their PQVOLT_ aliases) are removed from its
environment. NVOLT_SSH_KEY_PASSPHRASE is for CI only: it is ignored when
stdin is a terminal.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		environment, _ := cmd.Flags().GetString("env")
		projects, _ := cmd.Flags().GetStringSlice("project")
		command, _ := cmd.Flags().GetString("command")

		var execArgs []string
		if command != "" {
			// Use shell to execute string command
			execArgs = []string{"sh", "-c", command}
		} else if len(args) > 0 {
			// Use args directly
			execArgs = args
		} else {
			return fmt.Errorf("no command specified")
		}

		return runWithSecrets(environment, projects, execArgs)
	},
}

func runWithSecrets(environment string, projects []string, cmdArgs []string) error {
	// Ensure machine is initialized
	if err := EnsureMachineInitialized(); err != nil {
		return err
	}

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
	}

	// Signed vaults (and the downgrade check of unsigned ones) first.
	signedCtxs, err := openSignedProjects(projectsToLoad)
	if err != nil {
		return err
	}

	// Load this machine's decrypter ONCE for the whole run: for a PKCS#11
	// machine this opens a single token session (one PIN entry) reused across
	// every project's unwrap.
	ck, closeDec, err := loadClassicalKey()
	if err != nil {
		return fmt.Errorf("failed to load machine key: %w", err)
	}
	var closeOnce sync.Once
	releaseKey := func() { closeOnce.Do(func() { _ = closeDec() }) }
	defer releaseKey()
	pq, err := loadPQKey()
	if err != nil {
		return fmt.Errorf("failed to load machine pq key: %w", err)
	}

	// Load and merge secrets from all projects
	allSecrets := make(map[string]string)
	for i, projectInfo := range projectsToLoad {
		paths := vault.GetVaultPaths(projectInfo.VaultPath, projectInfo.ProjectName)

		if sc := signedCtxs[i]; sc != nil {
			// Signed vault: same verified loader as pull.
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
			return fmt.Errorf("failed to unwrap master key for project '%s': %w", projectInfo.DisplayName, err)
		}

		// Get list of secret files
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
			filename := filepath.Base(secretFile)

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

	ui.Success("%s", fmt.Sprintf("Loaded %d secrets from environment '%s'", len(allSecrets), ui.Cyan(environment)))
	announceRunning(cmdArgs)

	// Release the token before the child runs: the built-in TPM module holds
	// the token store lock until it is closed (rc2 item 24 review 3), and
	// other pqvolt processes must not wait for the child.
	releaseKey()

	// Prepare environment (without pqvolt's own credentials)
	env := childEnv(os.Environ(), allSecrets)

	// Execute command
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = env
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	err = cmd.Run()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			// Command exited with non-zero status
			os.Exit(exitErr.ExitCode())
		}
		return fmt.Errorf("failed to execute command: %w", err)
	}

	return nil
}

// scrubbedChildEnv are the credentials pqvolt itself consumes (the CI SSH key
// passphrase, the PKCS#11 PIN for pin_mode env and the new PIN of a PIN
// change, the GitHub token of `mobile link`, with their PQVOLT_ aliases).
// They are never handed to the command `run` starts (review rc1 L13).
var scrubbedChildEnv = []string{
	"NVOLT_SSH_KEY_PASSPHRASE", "PQVOLT_SSH_KEY_PASSPHRASE",
	"NVOLT_PKCS11_PIN", "PQVOLT_PKCS11_PIN",
	"NVOLT_PKCS11_NEW_PIN", "PQVOLT_PKCS11_NEW_PIN",
	"NVOLT_GITHUB_TOKEN", "PQVOLT_GITHUB_TOKEN",
}

// childEnv is base without scrubbedChildEnv, plus the decrypted secrets.
func childEnv(base []string, secrets map[string]string) []string {
	env := make([]string, 0, len(base)+len(secrets))
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		scrub := false
		for _, n := range scrubbedChildEnv {
			// Windows environment names are case-insensitive.
			if strings.EqualFold(k, n) {
				scrub = true
				break
			}
		}
		if !scrub {
			env = append(env, kv)
		}
	}
	for key, value := range secrets {
		env = append(env, fmt.Sprintf("%s=%s", key, value))
	}
	return env
}

func init() {
	runCmd.Flags().StringP("env", "e", "default", "Environment name")
	runCmd.Flags().StringSliceP("project", "p", []string{}, "Project name(s) - can be specified multiple times for composition")
	runCmd.Flags().StringP("command", "c", "", "Command to execute")
	rootCmd.AddCommand(runCmd)
}

// announceRunning prints the command line as plain text: a "%" in the user's
// command (cmd /c echo %VAR%) is never a format verb.
func announceRunning(cmdArgs []string) {
	ui.Info("Running: %s\n", ui.Gray(strings.Join(cmdArgs, " ")))
}

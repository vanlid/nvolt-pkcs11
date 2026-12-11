package cli

import (
	"fmt"
	"os"
	"time"

	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/spf13/cobra"
)

var vaultCmd = &cobra.Command{
	Use:   "vault",
	Short: "Vault management and verification commands",
	Long:  `Show vault information and verify integrity.`,
}

var vaultShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Display vault information and machine access",
	Long: `Show all registered machines, their fingerprints, access timestamps,
and available environments.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultShow()
	},
}

var vaultVerifyCmd = &cobra.Command{
	Use:   "verify",
	Short: "Verify vault integrity",
	Long: `Verify the integrity of encrypted files, wrapped keys, and vault structure.

This checks:
- All encrypted files are readable
- Wrapped keys are valid
- Machine public keys match fingerprints
- keyinfo.json structure is valid

In a signed vault it checks every signature and lists every file that does
not verify (exit status non-zero), pending members and secrets encrypted
with an older master key (a branch that added a secret merged after another
branch rotated), with the machines that held that key.

--fix (signed vaults) repairs those secrets: this machine's own wrap of the
environment is read from the git history (only versions whose signatures
verify), the old key is recovered with this machine's keys, and each secret
is re-encrypted with the current key and signed. It asks first (--yes does
not). Org vaults are committed and pushed; project vaults are left for you
to commit. Only a machine that held the old key can repair.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		fix, _ := cmd.Flags().GetBool("fix")
		yes, _ := cmd.Flags().GetBool("yes")
		return runVaultVerify(fix, yes)
	},
}

func runVaultShow() error {
	// Find vault path
	vaultPath, err := findVaultPath()
	if err != nil {
		return err
	}

	// TODO: In global mode with multiple projects, this should show project-specific info
	// For now, we use empty project name which works for local mode
	paths := vault.GetVaultPaths(vaultPath, "")

	ui.Section("Vault Information")
	fmt.Println()

	// Show vault location
	ui.PrintKeyValue("Vault Location", ui.Gray(vaultPath))

	// Signed vault (release 1.0.25.4): its ID and every machine's status.
	sc, err := openSigned(vaultPath, "")
	if err != nil {
		return err
	}
	status := map[string]string{}
	if sc != nil {
		defer sc.close()
		fmt.Printf("Vault: signed, ID %s (%s)\n", sign.ShortVaultID(sc.sv.VaultID), sc.sv.VaultID)
		ms, err := sc.sv.Machines()
		if err != nil {
			return err
		}
		for _, m := range ms {
			status[m.Info.ID] = machineStatusLabel(m)
		}
		if err := sc.sv.Commit(sc.trustPath); err != nil {
			return err
		}
	} else {
		fmt.Println("Vault: unsigned")
	}
	fmt.Println()

	// Get current machine info
	currentMachineInfo, err := vault.LoadMachineInfo()
	if err != nil {
		ui.Warning("Could not load current machine info: %v\n", err)
	} else {
		ui.Section("Current Machine:")
		ui.PrintKeyValue("  ID", ui.Cyan(currentMachineInfo.ID))
		ui.PrintKeyValue("  Hostname", currentMachineInfo.Hostname)
		ui.PrintKeyValue("  Protection", keyprovider.FormatTags(keyprovider.MachineTags(currentMachineInfo, "")))
		ui.PrintKeyValue("  Fingerprint", ui.Gray(currentMachineInfo.Fingerprint))
		ui.PrintKeyValue("  Machine code", ownCodeLabel(currentMachineInfo, sc != nil))
		fmt.Println()
	}

	// List all machines
	machines, err := vault.ListMachines(paths)
	if err != nil {
		return fmt.Errorf("failed to list machines: %w", err)
	}

	// List environments first to show access per environment
	envDirs, err := vault.ListDirs(paths.Secrets)
	if err != nil {
		ui.Warning("Could not list environments: %v", err)
		envDirs = []string{}
	}

	environments := []string{}
	for _, envDir := range envDirs {
		environments = append(environments, vault.GetDirName(envDir))
	}

	ui.Section(fmt.Sprintf("Registered Machines (%d):", len(machines)))
	if len(machines) == 0 {
		ui.Info(ui.Gray("  (none)"))
	} else {
		for _, m := range machines {
			fmt.Println()
			ui.Info(fmt.Sprintf("  Machine: %s", ui.Cyan(m.ID)))
			ui.PrintKeyValue("    Hostname", m.Hostname)
			ui.PrintKeyValue("    Protection", keyprovider.FormatTags(keyprovider.MachineTags(m, "")))
			ui.PrintKeyValue("    Fingerprint", ui.Gray(m.Fingerprint))
			ui.PrintKeyValue("    Machine code", machineCodeLabelFor(m, sc != nil))
			if st, ok := status[m.ID]; ok {
				ui.PrintKeyValue("    Status", st)
			}
			ui.PrintKeyValue("    Created", ui.Gray(m.CreatedAt.Format(time.RFC3339)))
			if m.Description != "" {
				ui.PrintKeyValue("    Description", m.Description)
			}

			// Check access for each environment
			if len(environments) > 0 {
				ui.Info("    Access:")
				for _, env := range environments {
					wrappedKeyPath := paths.GetWrappedKeyPath(env, m.ID)
					hasKey := vault.FileExists(wrappedKeyPath)
					if hasKey {
						ui.Info(fmt.Sprintf("      %s: %s", ui.Cyan(env), ui.BrightGreen("✓")))
					} else {
						ui.Info(fmt.Sprintf("      %s: %s", ui.Gray(env), ui.Gray("✗")))
					}
				}
			} else {
				ui.Info(ui.Gray("    Access: (no environments)"))
			}
		}
	}

	fmt.Println()

	// List environments
	envDirs, err = vault.ListDirs(paths.Secrets)
	if err != nil {
		ui.Warning("Environments: (error listing: %v)", err)
		fmt.Println()
	} else if len(envDirs) == 0 {
		ui.Info(ui.Gray("Environments: (none)"))
		fmt.Println()
	} else {
		ui.Section(fmt.Sprintf("Environments (%d):", len(envDirs)))
		for _, envDir := range envDirs {
			envName := vault.GetDirName(envDir)
			secretFiles, err := vault.ListFiles(envDir)
			if err != nil {
				ui.Substep(fmt.Sprintf("%s %s", ui.Cyan(envName), ui.Red(fmt.Sprintf("(error: %v)", err))))
			} else {
				ui.Substep(fmt.Sprintf("%s (%d secret(s))", ui.Cyan(envName), len(secretFiles)))
			}
		}
		fmt.Println()
	}

	return nil
}

func runVaultVerify(fix, yes bool) error {
	// Find vault path
	vaultPath, err := findVaultPath()
	if err != nil {
		return err
	}

	// Signed vault (release 1.0.25.4): every signature; --fix repairs
	// stale-key secrets from git history.
	if fix && vault.IsGlobalMode(vaultPath) {
		ui.Step("Pulling latest changes from repository")
		if err := git.SafePull(vault.GetRepoPathFromVault(vaultPath)); err != nil {
			return fmt.Errorf("failed to pull latest changes: %w", err)
		}
	}
	if fix {
		if err := checkProjectHistory(vaultPath); err != nil {
			return err
		}
	}
	sc, err := openSigned(vaultPath, "")
	if err != nil {
		return err
	}
	if sc != nil {
		defer sc.close()
		return verifySigned(sc, fix, yes)
	}
	if fix {
		return fmt.Errorf("--fix repairs signed vaults only; this vault is not signed")
	}

	// Machines live at the vault root. Org vaults keep secrets and wraps per
	// project (<project>/secrets, <project>/wrapped_keys), so every project
	// is verified (rc2 item 25 F: only the root was, which in an org vault
	// checked nothing and reported success).
	paths := vault.GetVaultPaths(vaultPath, "")
	projects := []string{""}
	if vault.IsGlobalMode(vaultPath) {
		projects = orgProjects(vaultPath)
	}
	projectPaths := func(project string) *vault.Paths { return vault.GetVaultPaths(vaultPath, project) }
	label := func(project, env string) string {
		if project == "" {
			return env
		}
		return project + "/" + env
	}

	ui.Section("Verifying Vault Integrity")
	fmt.Println()

	errors := []string{}
	warnings := []string{}

	// Check vault structure
	ui.Step("Checking vault structure")
	structErr := error(nil)
	if vault.IsGlobalMode(vaultPath) {
		// Org layout: machines/ at the root, secrets/ and wrapped_keys/ per
		// project (none at the root).
		if st, err := os.Stat(paths.Machines); err != nil || !st.IsDir() {
			structErr = fmt.Errorf("required directory missing: %s", paths.Machines)
		} else if len(projects) == 0 {
			warnings = append(warnings, "No projects found in this org vault (no <project>/wrapped_keys)")
		}
	} else {
		structErr = vault.ValidateVaultStructure(vaultPath)
	}
	if structErr != nil {
		errors = append(errors, fmt.Sprintf("Vault structure invalid: %v", structErr))
	} else {
		ui.Success("Vault structure is valid")
	}

	// Check Git security
	ui.Step("Checking Git security")
	if err := vault.EnsurePrivateKeysNotInGit(vaultPath); err != nil {
		errors = append(errors, fmt.Sprintf("Private key security issue: %v", err))
	} else {
		ui.Success("Private keys are not in Git repository")
	}

	// Check .gitignore for sensitive patterns
	missing, err := vault.ValidateGitignore(vaultPath)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("Git ignore validation: %v", err))
	} else if len(missing) > 0 {
		for _, pattern := range missing {
			warnings = append(warnings, fmt.Sprintf("Missing .gitignore pattern: %s", pattern))
		}
	} else {
		ui.Success(".gitignore properly configured for sensitive files")
	}

	// Check current machine
	ui.Step("Checking current machine")
	currentMachine, err := vault.LoadMachineInfo()
	if err != nil {
		errors = append(errors, fmt.Sprintf("Cannot load current machine info: %v", err))
	} else {
		ui.Success("%s", fmt.Sprintf("Current machine: %s", ui.Cyan(currentMachine.ID)))

		// List environments to check access
		type projEnv struct{ project, env string }
		var envs []projEnv
		for _, project := range projects {
			envDirs, err := vault.ListDirs(projectPaths(project).Secrets)
			if err != nil {
				continue
			}
			for _, d := range envDirs {
				envs = append(envs, projEnv{project, vault.GetDirName(d)})
			}
		}
		if len(envs) > 0 {
			ui.Info("Checking access to environments...")
			// Load this machine's decrypter once for all environment checks.
			// A failure here (e.g. no key / token unavailable) is a warning,
			// not fatal: the rest of the vault report should still render.
			ck, closeDec, derr := loadClassicalKey()
			if derr != nil {
				warnings = append(warnings, fmt.Sprintf("Cannot load machine key to check environment access: %v", derr))
			} else {
				defer func() { _ = closeDec() }()
				pq, perr := loadPQKey()
				if perr != nil {
					warnings = append(warnings, fmt.Sprintf("Cannot load machine pq key: %v", perr))
				}
				for _, pe := range envs {
					envName := label(pe.project, pe.env)
					_, err := vault.UnwrapMasterKey(projectPaths(pe.project), pe.env, ck, pq)
					if err != nil {
						warnings = append(warnings, fmt.Sprintf("Current machine cannot unwrap master key for '%s': %v", envName, err))
					} else {
						ui.Info(fmt.Sprintf("  %s Can access '%s'", ui.BrightGreen("✓"), ui.Cyan(envName)))
					}
				}
			}
		}
	}

	// Check machines
	ui.Step("Checking registered machines")
	machines, err := vault.ListMachines(paths)
	if err != nil {
		errors = append(errors, fmt.Sprintf("Cannot list machines: %v", err))
	} else {
		ui.Success("%s", fmt.Sprintf("Found %d machine(s)", len(machines)))

		// Get list of environments (every project)
		type projEnv struct{ project, env string }
		var environments []projEnv
		for _, project := range projects {
			envDirs, err := vault.ListDirs(projectPaths(project).Secrets)
			if err != nil {
				continue
			}
			for _, envDir := range envDirs {
				environments = append(environments, projEnv{project, vault.GetDirName(envDir)})
			}
		}

		// Check each machine has wrapped keys for environments
		if len(environments) > 0 {
			for _, m := range machines {
				hasAnyKey := false
				for _, pe := range environments {
					wrappedKeyPath := projectPaths(pe.project).GetWrappedKeyPath(pe.env, m.ID)
					if vault.FileExists(wrappedKeyPath) {
						hasAnyKey = true
						break
					}
				}
				if !hasAnyKey {
					warnings = append(warnings, fmt.Sprintf("Machine %s has no wrapped keys in any environment", m.ID))
				}
			}
		}
	}

	// Check wrapped keys for orphans
	ui.Step("Checking wrapped keys")

	totalWrappedKeys := 0
	machineIDs := make(map[string]bool)
	for _, m := range machines {
		machineIDs[m.ID] = true
	}
	for _, project := range projects {
		pp := projectPaths(project)
		envDirs, err := vault.ListDirs(pp.Secrets)
		if err != nil {
			errors = append(errors, fmt.Sprintf("Cannot list environments of %s: %v", label(project, "(project)"), err))
			continue
		}

		// Iterate through each environment's wrapped keys
		for _, envDir := range envDirs {
			envName := vault.GetDirName(envDir)
			wrappedKeysEnvPath := pp.GetWrappedKeysEnvPath(envName)

			wrappedKeyFiles, err := vault.ListFiles(wrappedKeysEnvPath)
			if err != nil {
				// Skip if directory doesn't exist
				continue
			}

			totalWrappedKeys += len(wrappedKeyFiles)

			for _, keyFile := range wrappedKeyFiles {
				// Extract machine ID from filename (remove .json)
				filename := vault.GetDirName(keyFile)
				machineID := filename
				if len(filename) > 5 && filename[len(filename)-5:] == ".json" {
					machineID = filename[:len(filename)-5]
				}

				if !machineIDs[machineID] {
					warnings = append(warnings, fmt.Sprintf("Orphaned wrapped key found: %s/%s", label(project, envName), filename))
				}
			}
		}
	}
	ui.Success("%s", fmt.Sprintf("Found %d wrapped key(s) across all environments", totalWrappedKeys))

	// Check secrets
	ui.Step("Checking secrets")
	totalSecrets, totalEnvs := 0, 0
	for _, project := range projects {
		envDirs, err := vault.ListDirs(projectPaths(project).Secrets)
		if err != nil {
			errors = append(errors, fmt.Sprintf("Cannot list environments of %s: %v", label(project, "(project)"), err))
			continue
		}
		totalEnvs += len(envDirs)
		for _, envDir := range envDirs {
			secretFiles, err := vault.ListFiles(envDir)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("Cannot list secrets in %s: %v", envDir, err))
				continue
			}
			totalSecrets += len(secretFiles)
		}
	}
	ui.Success("%s", fmt.Sprintf("Found %d secret(s) across %d environment(s)", totalSecrets, totalEnvs))

	// Print summary
	ui.Section("Summary")

	if len(errors) > 0 {
		fmt.Printf("\n%s (%d):\n", ui.Red("Errors"), len(errors))
		for _, e := range errors {
			fmt.Printf("  %s %s\n", ui.Red("✗"), e)
		}
	}

	if len(warnings) > 0 {
		fmt.Printf("\n%s (%d):\n", ui.Yellow("Warnings"), len(warnings))
		for _, w := range warnings {
			fmt.Printf("  %s %s\n", ui.Yellow("⚠"), w)
		}
	}

	if len(errors) == 0 && len(warnings) == 0 {
		fmt.Println()
		ui.Success("Vault is healthy - no issues found")
	} else if len(errors) == 0 {
		fmt.Println()
		ui.Success("Vault is functional but has warnings")
	} else {
		fmt.Println()
		ui.Error("Vault has errors that need attention")
		return fmt.Errorf("vault verification failed with %d error(s)", len(errors))
	}

	return nil
}

func init() {
	vaultVerifyCmd.Flags().Bool("fix", false, "Signed vaults: repair secrets encrypted with an older key from git history")
	vaultVerifyCmd.Flags().Bool("yes", false, "With --fix: repair without asking")
	vaultCmd.AddCommand(vaultShowCmd)
	vaultCmd.AddCommand(vaultVerifyCmd)
	vaultCmd.AddCommand(vaultAcceptRewriteCmd)
	rootCmd.AddCommand(vaultCmd)
}

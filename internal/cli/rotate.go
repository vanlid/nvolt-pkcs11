package cli

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/internal/config"
	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/spf13/cobra"
)

var rotateCmd = &cobra.Command{
	Use:   "rotate",
	Short: "Rotate a project's master key and re-encrypt its secrets",
	Long: `Generate a new master key for an environment (or every environment with
--all-envs), re-encrypt all of its secrets with it and wrap it for every
machine that already has access (v2 for machines with a pq key, v1 otherwise;
refused under vault policy hybrid for machines without one). The access list
is unchanged: use it after removing a machine to cut it off.

Every secret is re-encrypted and every wrap computed in memory first; if any
step fails (a secret that does not decrypt, a machine the policy refuses)
nothing is written. With --all-envs this holds for all environments together.
Org vaults are committed and pushed once at the end; a failed push rolls the
local changes back.

Examples:
  pqvolt rotate                    # default environment
  pqvolt rotate -e production
  pqvolt rotate -p myapp --all-envs`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		project, _ := cmd.Flags().GetString("project")
		env, _ := cmd.Flags().GetString("env")
		allEnvs, _ := cmd.Flags().GetBool("all-envs")
		if allEnvs && cmd.Flags().Changed("env") {
			return fmt.Errorf("use either -e or --all-envs")
		}
		if allEnvs {
			env = ""
		}
		return runRotate(project, env, allEnvs)
	},
}

// runRotate rotates env (or every env with allEnvs, env then empty).
func runRotate(project, env string, allEnvs bool) (err error) {
	if allEnvs && env != "" {
		return fmt.Errorf("use either -e or --all-envs")
	}
	if !allEnvs && env == "" {
		env = "default"
	}
	if err := EnsureMachineInitialized(); err != nil {
		return err
	}
	vaultPath, err := findVaultPath()
	if err != nil {
		return err
	}
	global := vault.IsGlobalMode(vaultPath)
	var repoPath string
	if global {
		repoPath = vault.GetRepoPathFromVault(vaultPath)
		ui.Step("Pulling latest changes from repository")
		if err := git.SafePull(repoPath); err != nil {
			return fmt.Errorf("failed to pull latest changes: %w", err)
		}
		if project == "" {
			cwd, err := os.Getwd()
			if err != nil {
				return fmt.Errorf("failed to get current directory: %w", err)
			}
			detected, _, err := config.GetProjectName(cwd, "")
			if err != nil {
				return fmt.Errorf("failed to detect project name. Use -p flag to specify: %w", err)
			}
			project = detected
			ui.PrintDetected("Project", project)
		}
	}
	if err := checkProjectHistory(vaultPath); err != nil {
		return err
	}
	paths := vault.GetVaultPaths(vaultPath, project)
	cv := vault.CoreVault(paths)
	sc, err := openSigned(vaultPath, project)
	if err != nil {
		return err
	}
	defer sc.close()
	if err := checkOwnPQPublished(paths); err != nil {
		return err
	}

	self, err := vault.GetCurrentMachineID()
	if err != nil {
		return fmt.Errorf("failed to get current machine ID: %w", err)
	}

	envs := []string{env}
	if allEnvs {
		dirs, err := vault.ListDirs(paths.WrappedKeys)
		if err != nil {
			return err
		}
		envs = nil
		for _, d := range dirs {
			envs = append(envs, vault.GetDirName(d))
		}
		sort.Strings(envs)
		if len(envs) == 0 {
			return fmt.Errorf("no environments to rotate in %s", paths.WrappedKeys)
		}
	}
	var noAccess []string
	for _, e := range envs {
		if !vault.FileExists(paths.GetWrappedKeyPath(e, self)) {
			noAccess = append(noAccess, e)
		}
	}
	if len(noAccess) > 0 {
		return fmt.Errorf("this machine (%s) has no access to environment(s) %s; nothing rotated", self, strings.Join(noAccess, ", "))
	}
	if sc != nil {
		return rotateSigned(sc, project, envs)
	}

	ck, closeDec, err := loadClassicalKey()
	if err != nil {
		return fmt.Errorf("failed to load machine key: %w", err)
	}
	defer func() { _ = closeDec() }()
	pq, err := loadPQKey()
	if err != nil {
		return fmt.Errorf("failed to load machine pq key: %w", err)
	}

	// Everything in memory first: one failing env means no env is written.
	var plans []*vaultops.RotatePlan
	for _, e := range envs {
		ui.Step("%s", fmt.Sprintf("Preparing new master key for environment '%s'", ui.Cyan(e)))
		p, err := prepareRotation(paths, cv, e, ck, pq, self)
		if err != nil {
			return fmt.Errorf("environment %s: %w (nothing changed)", e, err)
		}
		plans = append(plans, p)
	}

	var cp *git.Checkpoint
	if global {
		if cp, err = git.NewCheckpoint(repoPath); err != nil {
			return err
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

	if err := vaultops.ApplyRotations(plans...); err != nil {
		return err
	}
	if global {
		ui.Step("Committing and pushing changes to repository")
		msg := fmt.Sprintf("Rotate master key for project '%s' environment(s) %s", project, strings.Join(envs, ", "))
		if err := git.CommitAndPush(repoPath, msg, project, vault.MachinesDir); err != nil {
			return fmt.Errorf("failed to commit and push rotation (local changes rolled back, nothing rotated): %w", err)
		}
		ui.Success("Changes committed and pushed")
	}
	for _, p := range plans {
		ui.Success("%s", fmt.Sprintf("%s: re-encrypted %d secret(s), new key wrapped for %d machine(s)",
			ui.Cyan(p.Env()), p.Secrets(), len(p.Machines())))
		for _, id := range p.Machines() {
			ui.Substep(id)
		}
		for _, id := range p.Stale() {
			ui.Warning("%s", fmt.Sprintf("%s: wrap file of unregistered machine %s left as is (old key)", p.Env(), id))
		}
	}

	fmt.Println()
	ui.Info(ui.Yellow("Note: ") + "Other machines must pull to use the new key.")
	return nil
}

// prepareRotation unwraps env's current key, generates the new one and
// computes the rotation in memory. Both keys are zeroed before it returns
// (the plan holds only ciphertexts and wraps).
func prepareRotation(paths *vault.Paths, cv vaultops.Vault, env string, ck hybrid.ClassicalKey, pq hybrid.PQKey, self string) (*vaultops.RotatePlan, error) {
	oldKey, err := vault.UnwrapMasterKey(paths, env, ck, pq)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(oldKey)
	newKey, err := crypto.GenerateAESKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate new master key: %w", err)
	}
	defer crypto.ZeroBytes(newKey)
	return cv.PrepareRotate(env, oldKey, newKey, self)
}

// rotateSigned rotates envs of a signed vault: every plan computed in memory
// first (Signed.PrepareRotate: handover signed by the old environment key,
// every holder checked with CheckTarget), applied together, committed once.
func rotateSigned(sc *signedCtx, project string, envs []string) (err error) {
	self := selfID()
	signer, err := sc.keys.signer()
	if err != nil {
		return err
	}
	ck, pq, err := sc.keys.load()
	if err != nil {
		return err
	}
	var plans []*vaultops.RotatePlan
	for _, e := range envs {
		ui.Step("%s", fmt.Sprintf("Preparing new master key for environment '%s'", ui.Cyan(e)))
		oldKey, err := sc.sv.Unwrap(e, self, ck, pq)
		if err != nil {
			return fmt.Errorf("environment %s: %w (nothing changed)", e, err)
		}
		newKey, err := crypto.GenerateAESKey()
		if err != nil {
			crypto.ZeroBytes(oldKey)
			return fmt.Errorf("failed to generate new master key: %w", err)
		}
		p, err := sc.sv.PrepareRotate(e, oldKey, newKey, signer)
		crypto.ZeroBytes(oldKey)
		crypto.ZeroBytes(newKey)
		if err != nil {
			return fmt.Errorf("environment %s: %w (nothing changed)", e, err)
		}
		plans = append(plans, p)
	}
	tx, err := beginSigned(sc)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = tx.rollback(err)
		}
	}()
	if err := tx.apply(vaultops.Changes{Rotations: plans}); err != nil {
		return err
	}
	msg := fmt.Sprintf("Rotate master key for project '%s' environment(s) %s", project, strings.Join(envs, ", "))
	if err := tx.commitPush(msg, project, vault.MachinesDir); err != nil {
		return fmt.Errorf("%w (nothing rotated)", err)
	}
	if err := sc.commit(envs...); err != nil {
		return err
	}
	for _, p := range plans {
		ui.Success("%s", fmt.Sprintf("%s: re-encrypted %d secret(s), new key wrapped for %d machine(s)",
			ui.Cyan(p.Env()), p.Secrets(), len(p.Machines())))
		for _, id := range p.Machines() {
			ui.Substep(id)
		}
		for _, id := range p.Stale() {
			ui.Warning("%s", fmt.Sprintf("%s: wrap file of %s left as is (not a member, older key or unverified)", p.Env(), id))
		}
	}
	fmt.Println()
	ui.Info(ui.Yellow("Note: ") + "Other machines must pull to use the new key.")
	return nil
}

func init() {
	rotateCmd.Flags().StringP("project", "p", "", "Project name (org vaults; auto-detected if not specified)")
	rotateCmd.Flags().StringP("env", "e", "default", "Environment name")
	rotateCmd.Flags().Bool("all-envs", false, "Rotate every environment of the project")
	rootCmd.AddCommand(rotateCmd)
}

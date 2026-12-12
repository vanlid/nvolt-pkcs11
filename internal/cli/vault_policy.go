package cli

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/spf13/cobra"
)

var vaultPolicyMinScheme string
var vaultPolicySigned, vaultPolicyYes bool

var vaultPolicyCmd = &cobra.Command{
	Use:   "policy",
	Short: "Show or set the vault policy (minimum wrap scheme)",
	Long: `Show the vault policy, or set its minimum wrap scheme with --min-scheme.

  v1      machines without a pq key get v1 (RSA-only) wraps (default)
  hybrid  every wrap must be v2 (hybrid RSA/P-256 + ML-KEM-768); granting,
          pushing or syncing for a machine without a pq key is refused, and
          reading a v1 or classical-only wrap is refused too (the error names
          the machine; fix: 'pqvolt machine upgrade' on it, which rewraps its
          own wraps, or a rewrap by another machine with 'pqvolt rotate')

Setting hybrid is refused while a machine with access to any environment
has no pq key: run 'pqvolt machine upgrade' on it first (or remove its access).
The policy is stored in policy.json next to machines/ (org vault: repo root;
project vault: .nvolt/) and is committed and pushed in org vaults.

--signed switches an existing vault to signed changes (release 1.0.25.3,
one way): a new vault ID and genesis list every current machine (this one
as a member, the others as pending members until a member vouches for them
with 'pqvolt machine vouch'), and every file is re-signed by this machine.
Every machine needs a pq key, and this machine needs access to every
environment (of every project in an org vault), or nothing is changed.
Afterwards pqvolt before 1.0.25.3 and upstream nvolt can no longer write to
the vault; the other machines show the vault ID and the member list on
their next command and ask once. A signed vault keeps min_scheme hybrid.

Examples:
  pqvolt vault policy
  pqvolt vault policy --min-scheme hybrid
  pqvolt vault policy --min-scheme v1
  pqvolt vault policy --signed`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVaultPolicy(vaultPolicyMinScheme, cmd.Flags().Changed("min-scheme"), vaultPolicySigned, vaultPolicyYes)
	},
}

// errAlreadySigned: --signed on a signed vault.
var errAlreadySigned = errors.New("the vault is already signed (the switch is one-way)")

// errSignedNeedsHybrid: --min-scheme v1 on a signed vault.
var errSignedNeedsHybrid = errors.New("signed vaults require min_scheme hybrid")

// runVaultPolicy prints the policy (set false) or sets min_scheme to scheme;
// signed switches the vault to signed changes (one way; yes: no question).
func runVaultPolicy(scheme string, set, signed, yes bool) (err error) {
	vaultPath, err := findVaultPath()
	if err != nil {
		return err
	}
	if signed {
		if set {
			return errors.New("use either --signed or --min-scheme")
		}
		return runVaultOptIn(vaultPath, yes)
	}
	if isSignedVault(vaultPath) {
		return signedPolicy(vaultPath, scheme, set)
	}
	if err := checkDowngrade(vaultPath); err != nil {
		return err
	}
	global := vault.IsGlobalMode(vaultPath)
	mp := vault.GetVaultPaths(vaultPath, "")
	dir := filepath.Dir(mp.Machines)
	policyPath := filepath.Join(dir, model.PolicyFileName)
	markerPath := filepath.Join(mp.Machines, model.MarkerFileName)

	if !set {
		pol, err := model.LoadPolicy(dir)
		if err != nil {
			return err
		}
		fmt.Printf("min_scheme: %s\n", pol.MinScheme)
		ui.Info(ui.Gray(policyPath))
		return nil
	}

	if scheme != "v1" && scheme != "hybrid" {
		return fmt.Errorf("unknown --min-scheme %q (want v1 or hybrid)", scheme)
	}

	var repoPath string
	if global {
		repoPath = vault.GetRepoPathFromVault(vaultPath)
		ui.Step("Pulling latest changes from repository")
		if err := git.SafePull(repoPath); err != nil {
			return fmt.Errorf("failed to pull latest changes: %w", err)
		}
	}

	if err := checkProjectHistory(vaultPath); err != nil {
		return err
	}
	cur, err := model.LoadPolicy(dir)
	if err != nil {
		return err
	}
	if cur.MinScheme == scheme && (scheme != "hybrid" || vault.FileExists(markerPath)) {
		ui.Success("%s", fmt.Sprintf("Vault policy is already min_scheme %s; nothing to do", scheme))
		return nil
	}

	if scheme == "hybrid" {
		if err := checkAllAccessHasPQ(vaultPath, global, mp); err != nil {
			return err
		}
	}

	// Write, and put everything back if anything (commit, push) fails.
	backup := fileBackup{}
	backup.add(policyPath)
	backup.add(markerPath)
	var cp *git.Checkpoint
	if global {
		if cp, err = git.NewCheckpoint(repoPath); err != nil {
			return err
		}
	}
	defer func() {
		if err == nil {
			return
		}
		repo := ""
		if global {
			if rerr := cp.Rollback(); rerr != nil {
				err = fmt.Errorf("%w (rollback failed: %v)", err, rerr)
			}
			repo = repoPath
		}
		backup.restoreIn(repo)
	}()

	if scheme == "hybrid" {
		// A hybrid vault is a v2-era vault: old binaries must fail closed.
		if err := vaultops.EnsureMarker(mp.Machines); err != nil {
			return fmt.Errorf("failed to write hybrid marker: %w", err)
		}
	}
	if err := model.SavePolicy(dir, model.Policy{MinScheme: scheme}); err != nil {
		return fmt.Errorf("failed to write %s: %w", policyPath, err)
	}

	if global {
		ui.Step("Committing and pushing changes to repository")
		msg := fmt.Sprintf("Set vault policy min_scheme %s", scheme)
		if err := git.CommitAndPush(repoPath, msg, vault.MachinesDir, model.PolicyFileName); err != nil {
			return fmt.Errorf("failed to commit and push policy (nothing changed): %w", err)
		}
	}
	ui.Success("%s", fmt.Sprintf("Vault policy set to min_scheme %s", scheme))
	return nil
}

// checkAllAccessHasPQ refuses when a registered machine that has a wrap in
// any environment (of any project, in org vaults) has no pq block, listing
// each such machine with where it has access. Wrap files of machines no
// longer in machines/ are ignored: nothing can wrap for them again.
func checkAllAccessHasPQ(vaultPath string, global bool, mp *vault.Paths) error {
	projects := []string{""}
	if global {
		projects = orgProjects(vaultPath)
	}
	access := map[string][]string{} // machine id -> "project/env" or "env"
	for _, project := range projects {
		paths := vault.GetVaultPaths(vaultPath, project)
		envDirs, _ := vault.ListDirs(paths.WrappedKeys)
		sort.Strings(envDirs)
		for _, d := range envDirs {
			env := vault.GetDirName(d)
			vers, err := vault.CoreVault(paths).WrapVersions(env)
			if err != nil {
				return fmt.Errorf("cannot check who has access: %w", err)
			}
			where := env
			if project != "" {
				where = project + "/" + env
			}
			for id := range vers {
				access[id] = append(access[id], where)
			}
		}
	}
	machines, err := vault.ListMachines(mp)
	if err != nil {
		return err
	}
	var lines []string
	for _, m := range machines {
		if m.PQ == nil && len(access[m.ID]) > 0 {
			sort.Strings(access[m.ID])
			lines = append(lines, fmt.Sprintf("  - %s (access: %s)", m.ID, strings.Join(access[m.ID], ", ")))
		}
	}
	if len(lines) > 0 {
		return fmt.Errorf("cannot set min_scheme hybrid: %d machine(s) with access have no pq key; run `pqvolt machine upgrade` on each (or remove their access):\n%s",
			len(lines), strings.Join(lines, "\n"))
	}
	return nil
}

// signedPolicy is `vault policy` on a signed vault: show it (verified),
// or refuse a change (min_scheme hybrid and signed are fixed).
func signedPolicy(vaultPath, scheme string, set bool) error {
	if set && scheme != "hybrid" {
		if scheme != "v1" {
			return fmt.Errorf("unknown --min-scheme %q (want v1 or hybrid)", scheme)
		}
		return errSignedNeedsHybrid
	}
	if vault.IsGlobalMode(vaultPath) {
		if err := git.SafePull(vault.GetRepoPathFromVault(vaultPath)); err != nil {
			return fmt.Errorf("failed to pull latest changes: %w", err)
		}
	}
	if err := checkProjectHistory(vaultPath); err != nil {
		return err
	}
	sc, err := openSigned(vaultPath, "")
	if err != nil {
		return err
	}
	defer sc.close()
	pp := filepath.Join(sc.sv.Root, model.PolicyFileName)
	if err := sc.sv.VerifyFile(pp); err != nil {
		return err
	}
	if set {
		ui.Success("Vault policy is already min_scheme hybrid; nothing to do")
		return nil
	}
	fmt.Println("min_scheme: hybrid")
	fmt.Printf("signed: true (vault ID %s)\n", sign.ShortVaultID(sc.sv.VaultID))
	ui.Info(ui.Gray(pp))
	return sc.sv.Commit(sc.trustPath)
}

func init() {
	vaultPolicyCmd.Flags().StringVar(&vaultPolicyMinScheme, "min-scheme", "", "Set the minimum wrap scheme: v1|hybrid")
	vaultPolicyCmd.Flags().BoolVar(&vaultPolicySigned, "signed", false, "Switch the vault to signed changes (one way; asks first)")
	vaultPolicyCmd.Flags().BoolVar(&vaultPolicyYes, "yes", false, "With --signed: switch without asking")
	vaultCmd.AddCommand(vaultPolicyCmd)
}

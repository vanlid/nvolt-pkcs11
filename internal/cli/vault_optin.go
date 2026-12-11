package cli

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// runVaultOptIn is `vault policy --signed` (spec 8): shows what happens,
// asks (unless yes), unwraps every environment of every project with one
// unseal (refused, before any write, when this machine lacks access to
// one), then vaultops.PlanOptIn writes everything as one unit, pins the new
// vault ID and commits it in org vaults.
func runVaultOptIn(vaultPath string, yes bool) (err error) {
	if err := EnsureMachineInitialized(); err != nil {
		return err
	}
	global := vault.IsGlobalMode(vaultPath)
	repoPath := ""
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
	if isSignedVault(vaultPath) {
		return errAlreadySigned
	}
	if _, err := openSigned(vaultPath, ""); err != nil { // downgrade check
		return err
	}
	mp := vault.GetVaultPaths(vaultPath, "")
	ms, err := vault.ListMachines(mp)
	if err != nil {
		return err
	}
	self := selfID()
	var noPQ []string
	listed := false
	for _, m := range ms {
		if m.PQ == nil {
			noPQ = append(noPQ, m.ID)
		}
		listed = listed || m.ID == self
	}
	if !listed {
		return fmt.Errorf("this machine (%s) is not registered in this vault", self)
	}
	if len(noPQ) > 0 {
		return fmt.Errorf("signed vaults need a pq key on every machine: %s (run 'pqvolt machine upgrade' on them)", strings.Join(noPQ, ", "))
	}

	projects := []string{""}
	layout := members.LayoutProject
	if global {
		projects = orgProjects(vaultPath)
		layout = members.LayoutOrg
		if len(projects) == 0 {
			return errors.New("opt-in: this org vault has no project yet")
		}
	}
	// Access check from the files first (no unseal): every environment of
	// every project needs a wrap for this machine.
	type penv struct{ project, env, label string }
	var envs []penv
	var missing []string
	for _, project := range projects {
		paths := vault.GetVaultPaths(vaultPath, project)
		names := map[string]bool{}
		for _, dir := range []string{paths.WrappedKeys, paths.Secrets} {
			ds, _ := vault.ListDirs(dir)
			for _, d := range ds {
				names[vault.GetDirName(d)] = true
			}
		}
		var sorted []string
		for n := range names {
			sorted = append(sorted, n)
		}
		sort.Strings(sorted)
		for _, env := range sorted {
			label := env
			if project != "" {
				label = project + "/" + env
			}
			if !vault.FileExists(paths.GetWrappedKeyPath(env, self)) {
				missing = append(missing, label)
				continue
			}
			envs = append(envs, penv{project, env, label})
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("the opting-in machine has no access to: %s", strings.Join(missing, ", "))
	}

	fmt.Println("This switches the vault to signed changes. It cannot be undone. Every machine needs pqvolt 1.0.25.3 or later; older pqvolt and upstream nvolt can no longer write to it.")
	fmt.Println("Machines:")
	for _, m := range ms {
		if m.ID == self {
			fmt.Printf("  %s  member (this machine)\n", m.ID)
		} else {
			fmt.Printf("  %s  pending (can read; signs after 'pqvolt machine vouch %s')\n", m.ID, m.ID)
		}
	}
	if !yes && !askYesNo("Switch to signed changes? [y/N]: ") {
		ui.Warning("Aborted")
		return errAborted("vault not switched")
	}

	home, err := vault.LoadMachineInfo()
	if err != nil {
		return fmt.Errorf("failed to load machine info: %w", err)
	}
	mi, err := signingIdentity(home)
	if err != nil {
		return err
	}
	keys := newMachineKeys()
	defer keys.close()
	signer, err := keys.signer()
	if err != nil {
		return err
	}
	ck, pq, err := keys.load()
	if err != nil {
		return err
	}
	mks := map[string][]byte{}
	defer func() {
		for _, k := range mks {
			crypto.ZeroBytes(k)
		}
	}()
	for _, e := range envs {
		mk, err := vault.UnwrapMasterKey(vault.GetVaultPaths(vaultPath, e.project), e.env, ck, pq)
		if err != nil {
			return fmt.Errorf("%s: %w (nothing changed)", e.label, err)
		}
		mks[e.label] = mk
	}
	var vs []vaultops.Vault
	for _, project := range projects {
		vs = append(vs, vault.CoreVault(vault.GetVaultPaths(vaultPath, project)))
	}
	first := vault.PublicMachineInfo(mi)
	first.Signing = mi.Signing
	id, ch, err := vaultops.PlanOptIn(vaultops.OptInInput{Projects: vs, Layout: layout, MasterKeys: mks, By: signer, Self: first})
	if err != nil {
		return fmt.Errorf("%w (nothing changed)", err)
	}

	var cp *git.Checkpoint
	if global {
		if cp, err = git.NewCheckpoint(repoPath); err != nil {
			return err
		}
	}
	pinned := false
	defer func() {
		if err == nil {
			return
		}
		if cp != nil {
			if rerr := cp.Rollback(); rerr != nil {
				err = fmt.Errorf("%w (rollback failed: %v)", err, rerr)
			}
		}
		if pinned {
			forgetPin(vaultPath)
		}
	}()
	if err := vaultops.Apply(ch); err != nil {
		return err
	}
	if err := pinVaultID(vaultPath, id); err != nil {
		return err
	}
	pinned = true
	if global {
		ui.Step("Committing and pushing changes to repository")
		msg := fmt.Sprintf("Switch vault to signed changes (%s)", sign.ShortVaultID(id))
		paths := signedCommitPaths(repoPath, append([]string{vault.MachinesDir}, projects...)...)
		if err := git.CommitAndPush(repoPath, msg, paths...); err != nil {
			return fmt.Errorf("failed to commit and push the switch (nothing changed): %w", err)
		}
	}
	sc, err := openSigned(vaultPath, "")
	if err == nil && sc != nil {
		for _, e := range envs {
			if psc, perr := sc.forProject(e.project); perr == nil {
				_, _ = psc.sv.EnvState(e.env)
			}
		}
		_ = sc.sv.Commit(sc.trustPath)
		sc.close()
	}
	ui.Success("%s", fmt.Sprintf("Vault switched to signed changes. Vault ID: %s (%s)", sign.ShortVaultID(id), id))
	ui.Info("Other machines will show this vault ID and the member list on their next command and ask once. Vouch for pending machines with 'pqvolt machine vouch <id>' after they ran pqvolt 1.0.25.3.")
	return nil
}

// publishPendingSigning runs after this machine confirmed a vault that
// switched to signed changes while it was a pending member: it publishes
// its self-signed machine file (signing key) once and asks for a vouch.
func publishPendingSigning(sc *signedCtx) error {
	self := selfID()
	if self == "" || sc.sv.State.StatusOf(self) != members.StatusPending {
		return nil
	}
	home, err := vault.LoadMachineInfo()
	if err != nil {
		return err
	}
	mi, err := signingIdentity(home)
	if err != nil {
		return err
	}
	var tx *signedTx
	if tx, err = beginSigned(sc); err != nil {
		return err
	}
	published, err := publishOwnMachine(sc, mi)
	if err != nil {
		return tx.rollback(err)
	}
	if published {
		if err := tx.commitPush("Publish signing key of machine "+self, vault.MachinesDir); err != nil {
			return tx.rollback(err)
		}
		if err := sc.reopen(); err != nil {
			return err
		}
	}
	ui.Info("%s", fmt.Sprintf("Ask a member to vouch for this machine: pqvolt machine vouch %s", self))
	return nil
}

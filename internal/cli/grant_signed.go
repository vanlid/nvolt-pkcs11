package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// signedTx runs a signed-vault write: an org vault gets a checkpoint (any
// failure puts the clone back); in a project vault the files written by
// earlier steps of the same command are removed again on failure.
type signedTx struct {
	cp       *git.Checkpoint
	repoPath string
	written  []vaultops.SignedWrite
	sc       *signedCtx
}

func beginSigned(sc *signedCtx) (*signedTx, error) {
	tx := &signedTx{sc: sc}
	if vault.IsGlobalMode(sc.vaultPath) {
		tx.repoPath = vault.GetRepoPathFromVault(sc.vaultPath)
		cp, err := git.NewCheckpoint(tx.repoPath)
		if err != nil {
			return nil, err
		}
		tx.cp = cp
	}
	return tx, nil
}

// apply writes ws (one unit) and remembers new files for a rollback.
func (tx *signedTx) apply(ch vaultops.Changes) error {
	if err := vaultops.Apply(ch); err != nil {
		return err
	}
	for _, w := range ch.Writes {
		tx.written = append(tx.written, w)
	}
	return nil
}

// rollback undoes the command's changes after a failure (wraps err).
func (tx *signedTx) rollback(err error) error {
	if tx.cp != nil {
		if rerr := tx.cp.Rollback(); rerr != nil {
			return fmt.Errorf("%w (rollback failed: %v)", err, rerr)
		}
		return err
	}
	for _, w := range tx.written {
		if !w.Remove && strings.Contains(w.Path, string(os.PathSeparator)+members.Dir+string(os.PathSeparator)) {
			_ = os.Remove(w.Path) // a membership record this run added
		}
	}
	return err
}

// commitPush commits and pushes an org vault (no-op for a project vault).
func (tx *signedTx) commitPush(msg string, paths ...string) error {
	if tx.repoPath == "" {
		return nil
	}
	ui.Step("Committing and pushing changes to repository")
	verify := func() error { return verifyWritten(tx.sc, tx.written) }
	if err := git.CommitAndPushVerified(tx.repoPath, msg, verify, signedCommitPaths(tx.repoPath, paths...)...); err != nil {
		return fmt.Errorf("failed to commit and push changes (local changes rolled back): %w", err)
	}
	ui.Success("Changes committed and pushed")
	return nil
}

// verifyWritten re-reads the vault after the pull before a push and checks
// every file this command wrote (Signed.CheckWritten): a concurrent
// rotation by another machine makes the push fail instead of landing a
// secret or wrap under the rotated-away key (review 25.4 B-M1).
func verifyWritten(sc *signedCtx, ws []vaultops.SignedWrite) error {
	if sc == nil || len(ws) == 0 {
		return nil
	}
	if err := sc.reopen(); err != nil {
		return err
	}
	for _, w := range ws {
		if w.Remove || !vault.FileExists(w.Path) {
			continue
		}
		sv := sc.sv
		if p := projectOfWrite(sc, w.Path); p != "" && p != sv.Project {
			o, err := sc.forProject(p)
			if err != nil {
				return err
			}
			sv = o.sv
		}
		if err := sv.CheckWritten(w.Path); err != nil {
			return err
		}
	}
	return nil
}

// projectOfWrite is the org project directory a written file belongs to
// ("" for root files and project vaults).
func projectOfWrite(sc *signedCtx, abs string) string {
	if !vault.IsGlobalMode(sc.vaultPath) {
		return ""
	}
	rel, err := filepath.Rel(vault.GetRepoPathFromVault(sc.vaultPath), abs)
	if err != nil {
		return ""
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) < 3 || parts[0] == vault.MachinesDir || parts[0] == members.Dir {
		return ""
	}
	return parts[0]
}

// verifiedMachineFile reads and verifies a machine's self-signed file.
func verifiedMachineFile(sc *signedCtx, id string) (*types.MachineInfo, error) {
	data, err := os.ReadFile(vault.GetVaultPaths(sc.vaultPath, "").GetMachineInfoPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("machine '%s' not found in vault", id)
	}
	if err != nil {
		return nil, err
	}
	m, _, err := members.VerifyMachineFile(data, id, sc.sv.VaultID)
	return m, err
}

// printMachineKeys shows what a vouch pins: ID, hostname, signing,
// classical and pq fingerprints, and the machine code the device shows
// (`pqvolt machine show`, the apps' own machine QR).
func printMachineKeys(m *types.MachineInfo) {
	fmt.Println()
	ui.PrintKeyValue("  Machine", ui.Cyan(m.ID))
	ui.PrintKeyValue("  Hostname", m.Hostname)
	if m.Signing != nil {
		ui.PrintKeyValue("  Signing key", m.Signing.Fingerprint)
	}
	ui.PrintKeyValue("  Classical key", m.Fingerprint)
	if m.PQ != nil {
		ui.PrintKeyValue("  PQ key", m.PQ.Fingerprint)
	}
	ui.PrintKeyValue("  Machine code", machineCodeLabelFor(m, true))
}

// deviceCode is the machine code the member confirmed on the device before
// a vouch or re-admission (review 25.4 A2, B-M2): --fingerprint, or "y" to
// "Does the device show this code?" on a terminal. --yes and piped answers
// never vouch. The core compares it again with the machine file it signs
// for (vaultops.CheckApproved).
func deviceCode(m *types.MachineInfo, fingerprint string) (string, error) {
	code, err := vaultops.ApprovalCode(m, true)
	if err != nil {
		return "", fmt.Errorf("machine %s has no machine code (its keys in the vault do not decode): %w", m.ID, err)
	}
	if fingerprint != "" {
		want, err := hybrid.ParseMachineCode(fingerprint)
		if err != nil {
			return "", fmt.Errorf("--fingerprint: %w", err)
		}
		if want != code {
			return "", fmt.Errorf("the machine code of %s in the vault is %s, which does not match --fingerprint %s: nothing was granted or vouched "+
				"(the record is not the device you checked, or someone replaced its signing key; compare with `pqvolt machine show` or the app on that device)",
				m.ID, code, want)
		}
		ui.Success("Machine code matches --fingerprint")
		return want, nil
	}
	if !stdinIsTerminal() {
		return "", fmt.Errorf("vouching for %s pins its signing key: pass --fingerprint <the code `pqvolt machine show` or the app shows on that device>, "+
			"or confirm the code on a terminal (--yes and piped answers do not vouch in a signed vault)", m.ID)
	}
	fmt.Println()
	ui.Info("Compare it with `pqvolt machine show` or the app's own machine QR on that device: the code covers its signing key.")
	if !askYesNo(fmt.Sprintf("Does %s show the machine code %s? [y/N]: ", m.ID, code)) {
		ui.Warning("Aborted")
		return "", errAborted("machine code not confirmed: nothing was vouched")
	}
	return code, nil
}

// grantSigned is `machine grant` in a signed vault. A member or pending
// member is granted after the usual confirmation. A machine that is not a
// member yet must have a valid self-signed machine file: its fingerprints
// are shown and the grant vouches for it (asked, unless yes). A removed
// machine is re-admitted only with a confirmation (--readmit, or a y to
// the re-admission question): readmit records first, then the grant.
// fingerprint is --fingerprint (the machine code the device shows).
func grantSigned(sc *signedCtx, id, env, project string, yes, readmit bool, fingerprint string) (err error) {
	self := selfID()
	label := sc.sv.Label(env)
	st := sc.sv.State.StatusOf(id)

	fmt.Println()
	if project != "" {
		ui.PrintKeyValue("  Project", ui.Cyan(project))
	}
	ui.PrintKeyValue("  Environment", ui.Cyan(env))
	var target *types.MachineInfo
	var approved string
	doReadmit := false
	switch st {
	case members.StatusMember, members.StatusPending:
		ui.PrintKeyValue("  Machine", ui.Cyan(id))
		m, err := verifiedMachineFile(sc, id)
		if err != nil {
			// a pending member's file may still be unsigned (opt-in)
			m, err = findVaultMachine(vault.GetVaultPaths(sc.vaultPath, ""), id)
		}
		if err == nil {
			ui.PrintKeyValue("  Machine code", machineCodeLabelFor(m, true))
		}
		if fingerprint != "" {
			if err != nil {
				return fmt.Errorf("cannot grant access: %w", err)
			}
			if _, err := deviceCode(m, fingerprint); err != nil {
				return err
			}
		}
		if !yes {
			fmt.Printf("\n%s ", ui.Yellow("Are you sure you want to grant access?"))
			if !askYesNo("(y/n): ") {
				ui.Warning("Aborted")
				return errAborted("access not granted")
			}
		}
	case members.StatusRemoved:
		m, err := verifiedMachineFile(sc, id)
		if err != nil {
			return err
		}
		printMachineKeys(m)
		h := members.H12(firstOf(sc.sv.State.Outstanding(id)))
		removedErr := members.Unverified("signed vault: machine %s was removed (removal %s): re-admit it to grant it again (pqvolt machine grant %s --readmit)", id, h, id)
		if !readmit && yes {
			return removedErr
		}
		if !(readmit && yes) && !askYesNo(fmt.Sprintf("Re-admit %s (removed in %s)? [y/N]: ", id, h)) {
			if !readmit {
				return removedErr
			}
			ui.Warning("Aborted")
			return errAborted("machine not re-admitted")
		}
		if approved, err = deviceCode(m, fingerprint); err != nil {
			return err
		}
		target, doReadmit = m, true
	default:
		m, err := verifiedMachineFile(sc, id)
		if err != nil {
			return err
		}
		printMachineKeys(m)
		if approved, err = deviceCode(m, fingerprint); err != nil {
			return err
		}
		if !yes && !askYesNo(fmt.Sprintf("Vouch for %s and grant it %s? [y/N]: ", id, label)) {
			ui.Warning("Aborted")
			return errAborted("machine not vouched for, access not granted")
		}
	}

	ui.Step("Loading master key")
	signer, err := sc.keys.signer()
	if err != nil {
		return err
	}
	ck, pq, err := sc.keys.load()
	if err != nil {
		return err
	}
	if !vault.FileExists(vault.GetVaultPaths(sc.vaultPath, project).GetWrappedKeyPath(env, self)) {
		ui.Error("%s", fmt.Sprintf("You don't have access to the '%s' environment", ui.Cyan(env)))
		fmt.Println()
		ui.Info("To grant access to another machine, you must first have access to the environment yourself.")
		return fmt.Errorf("no access to %s: ask someone with access to run: pqvolt machine grant %s -e %s", label, self, env)
	}
	mk, err := sc.sv.Unwrap(env, self, ck, pq)
	if err != nil {
		return fmt.Errorf("failed to unwrap master key: %w", err)
	}
	defer crypto.ZeroBytes(mk)
	ui.Success("Master key loaded")

	tx, err := beginSigned(sc)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = tx.rollback(err)
		}
	}()
	if doReadmit {
		ws, err := sc.sv.PrepareReadmit(target, signer, approved)
		if err != nil {
			return err
		}
		if err := tx.apply(vaultops.Changes{Writes: ws}); err != nil {
			return err
		}
		if err := sc.reopen(); err != nil {
			return err
		}
	}
	ui.Step("%s", fmt.Sprintf("Granting access to %s", ui.Cyan(id)))
	ws, vouched, err := sc.sv.Grant(env, id, mk, signer, approved)
	if err != nil {
		return fmt.Errorf("failed to grant access: %w", err)
	}
	granted := false
	for _, w := range ws {
		if strings.HasSuffix(w.Path, string(os.PathSeparator)+id+".json") && !strings.Contains(w.Path, string(os.PathSeparator)+members.Dir+string(os.PathSeparator)) {
			granted = true
		}
	}
	if err := tx.apply(vaultops.Changes{Writes: ws}); err != nil {
		return err
	}
	if granted || vouched || doReadmit {
		msg := fmt.Sprintf("Grant %s access to %s environment", id, env)
		if project != "" {
			msg = fmt.Sprintf("Grant %s access to %s/%s", id, project, env)
		}
		if err := tx.commitPush(msg, project, vault.MachinesDir); err != nil {
			return err
		}
	}
	if err := sc.commit(env); err != nil {
		return err
	}
	if doReadmit {
		ui.Success("%s", fmt.Sprintf("Re-admitted %s", ui.Cyan(id)))
	}
	if vouched {
		ui.Success("%s", fmt.Sprintf("Vouched for %s (it is now a member)", ui.Cyan(id)))
	}
	if granted {
		ui.Success("%s", fmt.Sprintf("Access granted to %s", ui.Cyan(id)))
		fmt.Println()
		ui.Info(fmt.Sprintf("Machine %s can now decrypt secrets in environment %s", ui.Cyan(id), ui.Cyan(env)))
	} else {
		ui.Success("%s", fmt.Sprintf("Machine %s already has access to environment %s", ui.Cyan(id), ui.Cyan(env)))
		fmt.Println()
		ui.Info("No changes needed")
	}
	return nil
}

func firstOf(xs []string) string {
	if len(xs) == 0 {
		return ""
	}
	return xs[0]
}

// syncSigned is `sync` in a signed vault: this machine's key of env is
// wrapped again for every machine with a verified wrap (CheckTarget for all,
// Signed.RewrapExisting); members and pending members without access are
// granted (auto-grant, or asked); machines that are not members are only
// listed: a grant that vouches needs 'pqvolt machine grant' (asked there).
// With rotate the key is rotated first (signed handover).
func syncSigned(sc *signedCtx, rotate bool, env string, autoGrant bool, project string) (err error) {
	self := selfID()
	signer, err := sc.keys.signer()
	if err != nil {
		return err
	}
	ck, pq, err := sc.keys.load()
	if err != nil {
		return err
	}
	mk, err := sc.sv.Unwrap(env, self, ck, pq)
	if err != nil {
		return fmt.Errorf("failed to unwrap master key: %w", err)
	}
	defer func() { crypto.ZeroBytes(mk) }()

	tx, err := beginSigned(sc)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = tx.rollback(err)
		}
	}()

	var ch vaultops.Changes
	if rotate {
		ui.Step("%s", fmt.Sprintf("Rotating master key for environment '%s'", ui.Cyan(env)))
		newKey, err := crypto.GenerateAESKey()
		if err != nil {
			return fmt.Errorf("failed to generate new master key: %w", err)
		}
		p, err := sc.sv.PrepareRotate(env, mk, newKey, signer)
		if err != nil {
			crypto.ZeroBytes(newKey)
			return fmt.Errorf("failed to rotate master key (nothing changed): %w", err)
		}
		if err := tx.apply(vaultops.Changes{Rotations: []*vaultops.RotatePlan{p}}); err != nil {
			crypto.ZeroBytes(newKey)
			return err
		}
		crypto.ZeroBytes(mk)
		mk = newKey
		if err := sc.reopen(); err != nil {
			return err
		}
		ui.Success("Generated new master key and re-encrypted all secrets")
	} else {
		ui.Step("%s", fmt.Sprintf("Re-wrapping master key for environment '%s'", ui.Cyan(env)))
		ws, err := sc.sv.RewrapExisting(env, mk, signer)
		if err != nil {
			return fmt.Errorf("failed to wrap master key: %w", err)
		}
		ch.Writes = append(ch.Writes, ws...)
	}

	ms, err := sc.sv.Machines()
	if err != nil {
		return err
	}
	paths := vault.GetVaultPaths(sc.vaultPath, project)
	var notMembers []string
	for _, m := range ms {
		id := m.Info.ID
		if vault.FileExists(paths.GetWrappedKeyPath(env, id)) || id == self {
			continue
		}
		// Pending machines get a new environment only with their vouch (Q5):
		// listed below for `machine grant`, like non-members.
		if m.Problem != "" || m.Status != members.StatusMember {
			notMembers = append(notMembers, id)
			continue
		}
		if !autoGrant {
			fmt.Printf("\nMachine '%s' (%s) does not have access to '%s' environment.\n", id, m.Info.Hostname, env)
			if !askYesNo("Grant access? (y/n): ") {
				fmt.Printf("⊘ Skipping machine '%s'\n", id)
				continue
			}
		}
		ws, _, err := sc.sv.Grant(env, id, mk, signer)
		if err != nil {
			return fmt.Errorf("failed to grant %s: %w", id, err)
		}
		ch.Writes = append(ch.Writes, ws...)
	}
	if err := tx.apply(ch); err != nil {
		return err
	}
	msg := "Re-wrap master key for all machines"
	if rotate {
		msg = "Rotate master key and re-encrypt all secrets"
	}
	if err := tx.commitPush(msg, project, vault.MachinesDir); err != nil {
		return err
	}
	if err := sc.commit(env); err != nil {
		return err
	}
	ui.Success("%s", fmt.Sprintf("Master key wrapped for the machines with access to %s", sc.sv.Label(env)))
	for _, id := range notMembers {
		ui.Warning("%s", fmt.Sprintf("%s: not a member: grant it with 'pqvolt machine grant %s'", id, id))
	}
	if rotate {
		fmt.Println()
		ui.Info(ui.Yellow("Note: ") + "The master key has been rotated. Other machines must pull to use the new key.")
	}
	return nil
}

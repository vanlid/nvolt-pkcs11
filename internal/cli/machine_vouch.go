package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/git"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/spf13/cobra"
)

var machineVouchYes bool

// machineVouchFingerprint is `machine vouch --fingerprint`: the machine code
// the device shows.
var machineVouchFingerprint string

var machineVouchCmd = &cobra.Command{
	Use:   "vouch <machine-id>",
	Short: "Vouch for a machine's signing key (signed vaults)",
	Long: `Vouch for a machine in a signed vault: after you check its fingerprints, a
signed vouch record makes it a member that can sign changes.

Use it for pending machines after an opt-in ('pqvolt vault policy --signed'
lists every existing machine as pending until a member vouches for it, after
that machine ran pqvolt 1.0.25.4 once), and for a machine that should sign
without being granted an environment yet. A first 'pqvolt machine grant'
vouches too.

The vouch pins the machine's signing key, so the machine code you compare
(shown here, and by 'pqvolt machine show' or the app on that device) covers
that key: confirm it on a terminal or pass it with --fingerprint. --yes and a
piped "y" never vouch on their own.

Examples:
  pqvolt machine vouch laptop-abc1234
  pqvolt machine vouch ci-runner-def5678 --fingerprint RVYK-WSBT-DU02-5QDS-7K3M --yes`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runMachineVouch(args[0], machineVouchYes)
	},
}

// runMachineVouch is `machine vouch <id>` (signed vaults only).
func runMachineVouch(id string, yes bool) (err error) {
	if err := EnsureMachineInitialized(); err != nil {
		return err
	}
	vaultPath, err := findVaultPath()
	if err != nil {
		return err
	}
	if vault.IsGlobalMode(vaultPath) {
		ui.Step("Pulling latest changes from repository")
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
	if sc == nil {
		return errors.New("vault is not signed: nothing to vouch")
	}
	defer sc.close()
	switch sc.sv.State.StatusOf(id) {
	case members.StatusMember:
		return fmt.Errorf("vouch refused: %s is already a member", id)
	case members.StatusRemoved:
		return fmt.Errorf("vouch refused: %s was removed; re-admit it with 'pqvolt machine grant %s --readmit'", id, id)
	}
	m, err := verifiedMachineFile(sc, id)
	if err != nil {
		return err
	}
	printMachineKeys(m)
	approved, err := deviceCode(m, machineVouchFingerprint)
	if err != nil {
		return err
	}
	if !yes && !askYesNo(fmt.Sprintf("Vouch for %s? [y/N]: ", id)) {
		ui.Warning("Aborted")
		return errAborted("machine not vouched for")
	}
	signer, err := sc.keys.signer()
	if err != nil {
		return err
	}
	w, err := sc.sv.PrepareVouch(id, signer, approved)
	if err != nil {
		return err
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
	if err := tx.apply(vaultops.Changes{Writes: []vaultops.SignedWrite{w}}); err != nil {
		return err
	}
	if err := tx.commitPush("Vouch for "+id, members.Dir); err != nil {
		return err
	}
	if err := sc.commit(); err != nil {
		return err
	}
	ui.Success("%s", fmt.Sprintf("Vouched for %s: it is a member now", ui.Cyan(id)))
	return nil
}

// rmSigned removes machines from a signed vault after the confirmation:
// a removal record per member (Signed.PrepareRemoval: access and keep
// lists), the machine files and their wraps; then every affected
// environment is rotated with signed plans, or with noRotate a signed
// rotation-pending entry is written where this machine has access (the
// others are named). Machines that never became members are just deleted.
// One signer load.
func rmSigned(sc *signedCtx, ids []string, affected []rmEnv, orphaned map[string]bool, noRotate bool) (err error) {
	self := selfID()
	signer, err := sc.keys.signer()
	if err != nil {
		return err
	}
	ck, pq, err := sc.keys.load()
	if err != nil {
		return err
	}
	var ch vaultops.Changes
	var hashes []string
	for _, id := range ids {
		switch sc.sv.State.StatusOf(id) {
		case members.StatusMember, members.StatusPending:
			w, err := sc.sv.PrepareRemoval(id, signer)
			if err != nil {
				return err
			}
			ch.Writes = append(ch.Writes, w)
			if h, err := recordHashOf(w); err == nil {
				hashes = append(hashes, members.H12(h))
			}
		}
		ch.Remove = append(ch.Remove, vault.GetVaultPaths(sc.vaultPath, "").GetMachineInfoPath(id))
	}

	var notPending, envs []string
	now := time.Now().UTC().Truncate(time.Second)
	for _, e := range affected {
		esc, err := sc.forProject(e.project)
		if err != nil {
			return err
		}
		envs = append(envs, e.env)
		hasAccess := self != "" && vault.FileExists(e.paths.GetWrappedKeyPath(e.env, self))
		switch {
		case orphaned[e.label()] || (noRotate && !hasAccess):
			for _, id := range e.ids {
				ch.Remove = append(ch.Remove, e.paths.GetWrappedKeyPath(e.env, id))
			}
			if noRotate && !orphaned[e.label()] {
				notPending = append(notPending, e.label())
			}
		case noRotate:
			mk, err := esc.sv.Unwrap(e.env, self, ck, pq)
			if err != nil {
				return fmt.Errorf("%s: %w (nothing changed)", e.label(), err)
			}
			var add []model.PendingEntry
			for _, id := range e.ids {
				add = append(add, model.PendingEntry{MachineID: id, RemovedAt: now, RemovedBy: self})
				ch.Remove = append(ch.Remove, e.paths.GetWrappedKeyPath(e.env, id))
			}
			w, err := esc.sv.PendingWrite(e.env, mk, signer, add)
			crypto.ZeroBytes(mk)
			if err != nil {
				return fmt.Errorf("%s: %w (nothing changed)", e.label(), err)
			}
			ch.Writes = append(ch.Writes, w)
		default:
			ui.Step("%s", fmt.Sprintf("Preparing new master key for %s", ui.Cyan(e.label())))
			oldKey, err := esc.sv.Unwrap(e.env, self, ck, pq)
			if err != nil {
				return fmt.Errorf("%s: %w (nothing changed)", e.label(), err)
			}
			newKey, err := crypto.GenerateAESKey()
			if err != nil {
				crypto.ZeroBytes(oldKey)
				return err
			}
			p, err := esc.sv.PrepareRevoke(e.env, oldKey, newKey, signer, e.ids)
			crypto.ZeroBytes(oldKey)
			crypto.ZeroBytes(newKey)
			if err != nil {
				return fmt.Errorf("%s: %w (nothing changed)", e.label(), err)
			}
			ch.Rotations = append(ch.Rotations, p)
		}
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
	if err := tx.apply(ch); err != nil {
		return err
	}
	var msgs []string
	for i, id := range ids {
		if i < len(hashes) {
			msgs = append(msgs, fmt.Sprintf("Remove machine %s (removal %s)", id, hashes[i]))
		} else {
			msgs = append(msgs, fmt.Sprintf("Remove machine %s", id))
		}
	}
	projects := []string{}
	if vault.IsGlobalMode(sc.vaultPath) {
		projects = orgProjects(sc.vaultPath)
	}
	if err := tx.commitPush(strings.Join(msgs, "; "), append([]string{vault.MachinesDir}, projects...)...); err != nil {
		return fmt.Errorf("%w (nothing removed)", err)
	}
	if err := sc.reopen(); err != nil {
		return err
	}
	if err := sc.sv.Commit(sc.trustPath); err != nil {
		return err
	}
	ui.Success("%s", fmt.Sprintf("Removed %s", strings.Join(ids, ", ")))
	for _, p := range ch.Rotations {
		ui.Substep(fmt.Sprintf("%s: re-encrypted %d secret(s), new key wrapped for %d machine(s)", p.Env(), p.Secrets(), len(p.Machines())))
	}
	if noRotate && len(affected) > 0 {
		ui.Warning("Key rotation pending: the removed machines can still decrypt with the old master key until you run 'pqvolt rotate' (shown by 'pqvolt status')")
		if len(notPending) > 0 {
			sort.Strings(notPending)
			ui.Warning("%s", fmt.Sprintf("Not recorded as pending (no access here): %s; a machine with access should run 'pqvolt rotate -e <env>'", strings.Join(notPending, ", ")))
		}
	}
	return nil
}

// signedHoldersAfter lists the machines other than remove whose wrap in env
// verifies (signed vault): who still holds env's key after the removal.
func signedHoldersAfter(paths *vault.Paths, env string, remove []string, sc *signedCtx) ([]string, error) {
	ents, err := os.ReadDir(paths.GetWrappedKeysEnvPath(env))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || e.IsDir() || contains(remove, id) {
			continue
		}
		if sc.sv.VerifyFile(filepath.Join(paths.GetWrappedKeysEnvPath(env), e.Name())) == nil {
			out = append(out, id)
		}
	}
	return out, nil
}

// recordHashOf is a membership record's hash (its file name carries the
// first 16 hex digits; the content hash is what removals are named by).
func recordHashOf(w vaultops.SignedWrite) (string, error) {
	return signedfile.Hash(w.Data)
}

func init() {
	machineVouchCmd.Flags().BoolVar(&machineVouchYes, "yes", false, "Vouch without the final question (the machine code still needs --fingerprint or a terminal)")
	machineVouchCmd.Flags().StringVar(&machineVouchFingerprint, "fingerprint", "", "The machine code the device shows (`pqvolt machine show`); compared instead of asked, a mismatch vouches nothing")
}

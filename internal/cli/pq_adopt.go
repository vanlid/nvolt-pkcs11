package cli

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// Shared hardware identity, rotation on another computer (rc2 finding 7):
// two computers use the same machine identity (the same YubiKey: same
// classical key, same machine ID). When one of them rotates the pq key
// (`machine upgrade --rotate-pq`) it publishes the new key and its sealed
// seed in the vault and rewrites its wraps for it. The other computer's
// home still has the old key; on its next unwrap of such a wrap it takes
// over the vault's key, exactly as join does on a fresh home, and only
// after verifying it (see adoptPublishedPQ).

func init() {
	vault.AdoptPublishedPQ = adoptPublishedPQ
	keyprovider.VaultPQKeys = vaultPQKeys
}

// vaultPQKeys returns the pq blocks the vaults this process sees publish for
// machineID.
func vaultPQKeys(machineID string) []*types.PQInfo {
	cands, err := candidateVaults()
	if err != nil {
		return nil
	}
	var out []*types.PQInfo
	for _, v := range cands {
		m, err := findVaultMachine(v.machinesPaths(), machineID)
		if err != nil || m.PQ == nil {
			continue
		}
		out = append(out, m.PQ)
	}
	return out
}

// adoptPublishedPQ replaces this home's pq key (mi) with the one the vault
// publishes for the same machine (vm), after checking, before anything is
// written:
//
//   - vm is this machine: same ID and the same classical public key;
//   - the vault's key is not one this home's key replaced (no rollback to a
//     key this computer already rotated away from);
//   - no rotation of this computer's own is unfinished (<id>.sealed.prev);
//   - the published sealed seed unseals with this machine's own sealer (the
//     one it names: fido2 needs this security key, PIN and touch; tpm this
//     token; software this machine's private key), bound to this machine ID
//     and the vault's fingerprint, and derives exactly the vault's pq public
//     key, whose fingerprint must match (keyprovider.VerifyPublishedPQKey).
//
// A key that cannot be verified is never adopted: the error says why and
// nothing changed. On success the local sealed seed and machine-info.json's
// pq block (and pq_sealer) are the vault's. The previous sealed seed is kept
// in <id>.sealed.prev only while a vault this computer sees still lists the
// previous key (as a partial rotation does: a plain `pqvolt machine upgrade`
// then moves that vault over and deletes it); otherwise it is dropped, as a
// completed rotation drops it.
func adoptPublishedPQ(paths *vault.Paths, mi, vm *types.MachineInfo) (hybrid.PQKey, error) {
	notAdopting := func(format string, a ...any) error {
		return fmt.Errorf(format+"; not adopting it (nothing changed)", a...)
	}
	switch {
	case vm == nil || vm.PQ == nil:
		return nil, errors.New("the vault lists no post-quantum key for this machine")
	case vm.ID != mi.ID || spkiOf(vm.PublicKey) == nil || string(spkiOf(vm.PublicKey)) != string(spkiOf(mi.PublicKey)):
		return nil, notAdopting("the vault's machine file %s is not this machine (other ID or classical public key)", vm.ID)
	case vm.PQ.SealedSeed == nil:
		return nil, notAdopting("the vault publishes no sealed seed for key %s, so this computer cannot verify it holds that key", vm.PQ.Fingerprint)
	case mi.PQ != nil && mi.PQ.ReplacesKey(vm.PQ.Fingerprint):
		return nil, notAdopting("the vault's key %s is an older key this computer already replaced", vm.PQ.Fingerprint)
	}
	sealedPath, err := keyprovider.SealedPath(mi.ID)
	if err != nil {
		return nil, err
	}
	prevPath := sealedPath + ".prev"
	if vault.FileExists(prevPath) {
		return nil, notAdopting("a post-quantum key rotation on this computer is not finished (%s exists); "+
			"run `pqvolt machine upgrade` first", prevPath)
	}
	src := types.KeySource{Source: "software"}
	if mi.KeySource != nil {
		src = *mi.KeySource
	}
	src.PQSealer = vm.PQ.SealedSeed.Sealer
	blob, key, err := keyprovider.VerifyPublishedPQKey(mi.ID, &src, vm.PQ)
	if err != nil {
		return nil, notAdopting("could not verify the vault's key %s with this machine's %s sealer: %v",
			vm.PQ.Fingerprint, vm.PQ.SealedSeed.Sealer, err)
	}

	// The previous seed: kept only while a vault still needs it.
	var oldBlob []byte
	var stillOld []string
	if mi.PQ != nil {
		oldBlob, _ = os.ReadFile(sealedPath)
		if oldBlob == nil && mi.PQ.SealedSeed != nil {
			oldBlob, _ = base64.StdEncoding.DecodeString(mi.PQ.SealedSeed.Blob)
		}
		if cands, err := candidateVaults(); err == nil {
			for _, v := range cands {
				if m, err := findVaultMachine(v.machinesPaths(), mi.ID); err == nil && m.PQ != nil && m.PQ.Fingerprint == mi.PQ.Fingerprint {
					stillOld = append(stillOld, v.name())
				}
			}
		}
	}
	keepPrev := len(stillOld) > 0 && len(oldBlob) > 0

	hp, err := vault.GetHomePaths()
	if err != nil {
		return nil, err
	}
	pq := *vm.PQ
	adopted := *mi
	adopted.PQ = &pq
	adopted.KeySource = &src

	// Write: .prev (if kept), the sealed seed, then machine-info.json; undo
	// on a failure. A crash between the last two leaves a sealed seed bound
	// to the vault's key next to the old machine-info: the next unwrap finds
	// the same mismatch and verifies and adopts again.
	if keepPrev {
		if err := seal.WriteSealed(prevPath, oldBlob); err != nil {
			return nil, notAdopting("could not keep the previous sealed seed in %s: %v", prevPath, err)
		}
	}
	undo := func() {
		if len(oldBlob) > 0 {
			_ = seal.WriteSealed(sealedPath, oldBlob)
		} else {
			_ = os.Remove(sealedPath)
		}
		if keepPrev {
			_ = os.Remove(prevPath)
		}
	}
	if err := seal.WriteSealed(sealedPath, blob); err != nil {
		undo()
		return nil, notAdopting("could not write %s: %v", sealedPath, err)
	}
	if err := vault.SaveMachineInfo(hp.MachineInfo, &adopted); err != nil {
		undo()
		return nil, notAdopting("could not save machine info: %v", err)
	}
	keyprovider.SetAdoptedPQKey(mi.ID, key)

	from := "a different"
	if vm.PQ.ReplacesKey(fpOf(mi.PQ)) {
		from = "a newer"
	}
	ui.Step("%s", fmt.Sprintf("The vault has %s post-quantum key for machine %s (%s), published from another computer with the same machine key",
		from, ui.Cyan(mi.ID), vm.PQ.Fingerprint))
	ui.Success("%s", fmt.Sprintf("Verified it with this machine's %s sealer and took it over (it replaces %s here); local sealed seed updated",
		vm.PQ.SealedSeed.Sealer, fpOf(mi.PQ)))
	if keepPrev {
		ui.Info("%s", fmt.Sprintf("%s still list(s) the previous key %s for this machine; the previous sealed seed is kept in %s until "+
			"`pqvolt machine upgrade` moves them to the new key", strings.Join(stillOld, ", "), fpOf(mi.PQ), prevPath))
	}
	return key, nil
}

func fpOf(p *types.PQInfo) string {
	if p == nil {
		return "(none)"
	}
	return p.Fingerprint
}

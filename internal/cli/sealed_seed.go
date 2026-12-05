package cli

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"sort"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/types"
)

// Sealed seed in the vault (rc2 item 20G): machines/<id>.json
// pq.sealed_seed holds the machine's SEALED ML-KEM seed (a bound blob, see
// pkg/core/seal), so a machine whose sealer is portable hardware (fido2) or
// whose ~/.nvolt was lost can recover its seed from the vault.

func init() {
	keyprovider.VaultSealedSeeds = vaultSealedSeeds
}

// vaultSealedSeeds returns the pq.sealed_seed records published for
// machineID in the vaults this process sees (./.nvolt and the org vaults).
func vaultSealedSeeds(machineID string) []*types.SealedSeed {
	cands, err := candidateVaults()
	if err != nil {
		return nil
	}
	var out []*types.SealedSeed
	for _, v := range cands {
		m, err := findVaultMachine(v.machinesPaths(), machineID)
		if err != nil || m.PQ == nil || m.PQ.SealedSeed == nil {
			continue
		}
		out = append(out, m.PQ.SealedSeed)
	}
	return out
}

// spkiOf returns the DER inside a PEM public key ("" -> nil).
func spkiOf(pemKey string) []byte {
	blk, _ := pem.Decode([]byte(pemKey))
	if blk == nil {
		return nil
	}
	return blk.Bytes
}

// sealedSeedEqual compares two published sealed seeds.
func sealedSeedEqual(a, b *types.SealedSeed) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// pqSame reports whether a vault's pq block already equals want (key and
// published sealed seed).
func pqSame(have, want *types.PQInfo) bool {
	return have != nil && want != nil && have.PublicKey == want.PublicKey && sealedSeedEqual(have.SealedSeed, want.SealedSeed)
}

// adoptVaultIdentity is the "same hardware key on a new computer" step of
// init/join: when the vault does not list this machine's ID but lists a
// machine with the same public key (the same YubiKey/TPM/SSH key enrolled on
// a fresh ~/.nvolt), this machine takes over that identity: its ID, key type
// and pq block. With a published sealed seed, the pq sealer is set from it
// and the seed is unsealed (fido2: PIN + touch) and cached locally. It
// returns the (possibly updated) machine info and whether it adopted.
//
// A fresh home on the SAME computer (lost ~/.nvolt) derives the same machine
// ID as before, so the vault already lists this ID: then only a pq block the
// fresh home lacks is taken over (same key required); otherwise nothing.
func adoptVaultIdentity(paths *vault.Paths, mi *types.MachineInfo) (*types.MachineInfo, bool, error) {
	sameID := vault.FileExists(paths.GetMachineInfoPath(mi.ID))
	if sameID && mi.PQ != nil {
		return mi, false, nil
	}
	own := spkiOf(mi.PublicKey)
	if own == nil {
		return mi, false, nil
	}
	ms, err := vault.ListMachines(paths)
	if err != nil {
		return nil, false, err
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].ID < ms[j].ID })
	var m *types.MachineInfo
	for _, x := range ms {
		if sameID && x.ID != mi.ID {
			continue
		}
		if bytes.Equal(spkiOf(x.PublicKey), own) {
			m = x
			break
		}
	}
	if m == nil || (sameID && m.PQ == nil) {
		return mi, false, nil
	}
	hp, err := vault.GetHomePaths()
	if err != nil {
		return nil, false, err
	}
	if mi.PQ != nil && (m.PQ == nil || m.PQ.PublicKey != mi.PQ.PublicKey) {
		return nil, false, fmt.Errorf("the vault lists this machine's key as machine %s with another pq key; not adopting it (nothing changed)", m.ID)
	}
	ui.Step("%s", fmt.Sprintf("This key is already registered in the vault as machine %s; using that identity", ui.Cyan(m.ID)))
	adopted := *mi
	adopted.ID = m.ID
	adopted.KeyType = m.KeyType
	adopted.PQ = m.PQ
	if m.PQ != nil && m.PQ.SealedSeed != nil {
		src := types.KeySource{Source: "software"}
		if mi.KeySource != nil {
			src = *mi.KeySource
		}
		src.PQSealer = m.PQ.SealedSeed.Sealer
		adopted.KeySource = &src
	}
	if err := vault.SaveMachineInfo(hp.MachineInfo, &adopted); err != nil {
		return nil, false, fmt.Errorf("failed to save machine info: %w", err)
	}
	switch {
	case m.PQ == nil:
	case m.PQ.SealedSeed == nil:
		ui.Warning("%s", fmt.Sprintf("Machine %s has a pq key but its sealed seed is not in the vault; v2 environments need `pqvolt machine upgrade --force` and a new grant", m.ID))
	default:
		if _, err := keyprovider.LoadPQKey(m.ID); err != nil {
			ui.Warning("%s", fmt.Sprintf("Could not unseal the pq seed published in the vault (sealer %s): %v", m.PQ.SealedSeed.Sealer, err))
		} else {
			ui.Success("%s", fmt.Sprintf("Recovered the pq seed from the vault (sealer %s); cached locally", m.PQ.SealedSeed.Sealer))
		}
	}
	return &adopted, true, nil
}

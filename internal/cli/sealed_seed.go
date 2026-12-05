package cli

import (
	"bytes"
	"encoding/pem"
	"fmt"
	"sort"
	"strings"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
	"github.com/spf13/cobra"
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

// adoptIdentityFlag is init's --adopt-identity: confirms taking over an
// identity found in the cwd-local vault (./.nvolt) without a prompt.
var adoptIdentityFlag bool

func addAdoptIdentityFlag(c *cobra.Command) {
	c.Flags().BoolVar(&adoptIdentityFlag, "adopt-identity", false,
		"Take over the identity the local vault (./.nvolt) lists for this machine's key without asking (only for a vault you trust)")
}

// confirmLocalAdopt asks before an identity is taken from the cwd-local
// vault (a ./.nvolt in the current directory may come from anyone): yes with
// --adopt-identity, else a y/N question at a terminal, else refused.
func confirmLocalAdopt(id string) error {
	if adoptIdentityFlag {
		return nil
	}
	refuse := fmt.Errorf("the vault in ./.nvolt lists this machine's key as machine %s; to take over that identity "+
		"re-run with --adopt-identity (only for a vault you trust; nothing changed)", id)
	if !stdinIsTerminal() {
		return refuse
	}
	fmt.Printf("The vault in ./.nvolt (current directory) lists this machine's key as machine %s.\n"+
		"Take over that identity? Only do this for a vault you trust. [y/N]: ", id)
	var answer string
	_, _ = fmt.Scanln(&answer)
	if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
		return refuse
	}
	return nil
}

// adoptVaultIdentity is the "same hardware key on a new computer" step of
// init/join: when the vault does not list this machine's ID but lists a
// machine with the same public key (the same YubiKey/TPM/SSH key enrolled on
// a fresh ~/.nvolt), this machine takes over that identity: its ID, key type
// and pq block. It returns the (possibly updated) machine info and whether
// it adopted.
//
// The vault is not trusted for this (anyone with write access, or whoever
// made a ./.nvolt, can plant a machine file with this machine's public key):
// more than one matching machine is refused, the pq fingerprint must match
// the pq key, and a pq block is only taken over when its published sealed
// seed unseals here (fido2: PIN + touch) to exactly that pq key. All checks
// run before anything is saved; a refusal changes nothing. local marks the
// cwd-local vault, which also needs confirmation (confirmLocalAdopt).
//
// A fresh home on the SAME computer (lost ~/.nvolt) derives the same machine
// ID as before, so the vault already lists this ID: then only a pq block the
// fresh home lacks is taken over (same checks); otherwise nothing.
func adoptVaultIdentity(paths *vault.Paths, mi *types.MachineInfo, local bool) (*types.MachineInfo, bool, error) {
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
	var matches []*types.MachineInfo
	for _, x := range ms {
		if sameID && x.ID != mi.ID {
			continue
		}
		if bytes.Equal(spkiOf(x.PublicKey), own) {
			matches = append(matches, x)
		}
	}
	if len(matches) == 0 {
		return mi, false, nil
	}
	if len(matches) > 1 {
		ids := make([]string, len(matches))
		for i, x := range matches {
			ids[i] = x.ID
		}
		return nil, false, fmt.Errorf("the vault lists this machine's key as more than one machine (%s); not adopting any "+
			"(nothing changed). Remove the stale ones with `pqvolt machine rm <id>` from a machine with access", strings.Join(ids, ", "))
	}
	m := matches[0]
	if sameID && m.PQ == nil {
		return mi, false, nil
	}
	if mi.PQ != nil && (m.PQ == nil || m.PQ.PublicKey != mi.PQ.PublicKey) {
		return nil, false, fmt.Errorf("the vault lists this machine's key as machine %s with another pq key; not adopting it (nothing changed)", m.ID)
	}
	adopted := *mi
	adopted.ID = m.ID
	adopted.KeyType = m.KeyType
	adopted.PQ = m.PQ
	if m.PQ != nil {
		if m.PQ.SealedSeed == nil {
			msg := fmt.Sprintf("machine %s in the vault has a pq key but no published sealed seed, so this computer cannot prove "+
				"it holds that key; not adopting it (nothing changed)", m.ID)
			if sameID {
				ui.Warning("%s; v2 environments need `pqvolt machine upgrade --force` and a new grant", msg)
				return mi, false, nil
			}
			return nil, false, fmt.Errorf("%s. Use the original ~/.nvolt, or remove that machine (`pqvolt machine rm %s`) and join again", msg, m.ID)
		}
		src := types.KeySource{Source: "software"}
		if mi.KeySource != nil {
			src = *mi.KeySource
		}
		src.PQSealer = m.PQ.SealedSeed.Sealer
		adopted.KeySource = &src
	}
	if local {
		if err := confirmLocalAdopt(m.ID); err != nil {
			return nil, false, err
		}
	}
	var blob []byte
	if m.PQ != nil {
		if blob, err = keyprovider.VerifyPublishedPQ(m.ID, adopted.KeySource, m.PQ); err != nil {
			return nil, false, fmt.Errorf("this machine's key is registered in the vault as machine %s, but its published pq key "+
				"could not be verified: could not unseal or check the sealed seed (sealer %s): %v; not adopting it (nothing changed)",
				m.ID, m.PQ.SealedSeed.Sealer, err)
		}
	}
	hp, err := vault.GetHomePaths()
	if err != nil {
		return nil, false, err
	}
	ui.Step("%s", fmt.Sprintf("This key is already registered in the vault as machine %s; using that identity", ui.Cyan(m.ID)))
	if err := vault.SaveMachineInfo(hp.MachineInfo, &adopted); err != nil {
		return nil, false, fmt.Errorf("failed to save machine info: %w", err)
	}
	if blob != nil {
		sp, err := keyprovider.SealedPath(m.ID)
		if err == nil {
			err = seal.WriteSealed(sp, blob)
		}
		if err != nil {
			ui.Warning("%s", fmt.Sprintf("Recovered the pq seed but could not cache it locally: %v", err))
		} else {
			ui.Success("%s", fmt.Sprintf("Recovered the pq seed from the vault (sealer %s); cached locally", m.PQ.SealedSeed.Sealer))
		}
	}
	return &adopted, true, nil
}

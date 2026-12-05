package cli

import (
	"fmt"

	"github.com/iluxav/nvolt/internal/vault"
)

// checkOwnPQPublished refuses to write in a vault whose entry for this
// machine lacks the pq key machine-info.json holds (or lists another one):
// writers there would wrap v1 for a machine that has a PQ key (spec §4), or
// v2 under a key this machine no longer has. Typical cause: a project vault
// in a directory where `pqvolt machine upgrade` never ran. A vault that does
// not list this machine at all is left to the command's own checks.
func checkOwnPQPublished(paths *vault.Paths) error {
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		return fmt.Errorf("failed to load machine info: %w", err)
	}
	if mi.PQ == nil {
		return nil
	}
	m, err := findVaultMachine(paths, mi.ID)
	if err != nil {
		return nil // not listed here
	}
	if m.PQ == nil || m.PQ.PublicKey != mi.PQ.PublicKey {
		state := "has no pq key"
		if m.PQ != nil {
			state = fmt.Sprintf("lists a different pq key (%s, this machine has %s)", m.PQ.Fingerprint, mi.PQ.Fingerprint)
		}
		return fmt.Errorf("this vault's entry for machine %s %s; run `pqvolt machine upgrade` in this directory first (nothing changed)", mi.ID, state)
	}
	return nil
}

package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/types"
)

// checkOwnPQPublished refuses to write in a vault whose entry for this
// machine lacks the pq key machine-info.json holds (or lists another one):
// writers there would wrap v1 for a machine that has a PQ key (spec §4), or
// v2 under a key this machine no longer has. Typical cause: a project vault
// in a directory where `pqvolt machine upgrade` never ran. A vault that does
// not list this machine at all is left to the command's own checks.
//
// Fail closed (rc2 item 25 F): a machines/ directory that cannot be read, or
// an entry for this machine that exists but cannot be read or parsed, is a
// refusal, not "not listed".
func checkOwnPQPublished(paths *vault.Paths) error {
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		return fmt.Errorf("failed to load machine info: %w", err)
	}
	if mi.PQ == nil {
		return nil
	}
	ms, err := vault.ListMachines(paths)
	if err != nil {
		return fmt.Errorf("cannot check this vault's entry for machine %s: %w (nothing changed)", mi.ID, err)
	}
	var m *types.MachineInfo
	for _, x := range ms {
		if x.ID == mi.ID {
			m = x
			break
		}
	}
	if m == nil {
		entry := paths.GetMachineInfoPath(mi.ID)
		if _, serr := os.Lstat(entry); serr == nil || !errors.Is(serr, os.ErrNotExist) {
			return fmt.Errorf("this vault's entry for machine %s (%s) cannot be read or parsed; fix or restore it first (nothing changed)", mi.ID, entry)
		}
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

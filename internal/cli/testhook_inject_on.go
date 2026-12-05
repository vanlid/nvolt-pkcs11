//go:build swtpm_e2e

package cli

import (
	"errors"
	"os"
)

// injectedUpgradeFailure (swtpm e2e builds only, tag swtpm_e2e): with
// NVOLT_TEST_INJECT_UPGRADE_FAILURE set, a vault update fails before
// anything is written, as an interrupted rotation would (rc2 item 24 C).
func injectedUpgradeFailure() error {
	if os.Getenv("NVOLT_TEST_INJECT_UPGRADE_FAILURE") != "" {
		return errors.New("injected failure (NVOLT_TEST_INJECT_UPGRADE_FAILURE)")
	}
	return nil
}

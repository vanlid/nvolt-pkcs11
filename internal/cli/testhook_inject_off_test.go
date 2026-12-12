//go:build !swtpm_e2e

package cli

import "testing"

// Review 9: a normal build ignores the rotation-failure test hook.
func TestInjectedUpgradeFailureOffInNormalBuilds(t *testing.T) {
	t.Setenv("NVOLT_TEST_INJECT_UPGRADE_FAILURE", "1")
	if err := injectedUpgradeFailure(); err != nil {
		t.Fatalf("hook active in a normal build: %v", err)
	}
}

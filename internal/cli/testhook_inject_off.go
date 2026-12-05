//go:build !swtpm_e2e

package cli

// injectedUpgradeFailure: the test hook exists only in swtpm e2e builds
// (tag swtpm_e2e); shipped binaries ignore NVOLT_TEST_INJECT_UPGRADE_FAILURE
// (rc2 item 24 review 9).
func injectedUpgradeFailure() error { return nil }

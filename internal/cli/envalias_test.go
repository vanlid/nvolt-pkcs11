package cli

import (
	"os"
	"testing"
)

func TestApplyEnvAliasesPQVOLTWins(t *testing.T) {
	t.Setenv("NVOLT_CONFIG", "/from/nvolt")
	t.Setenv("PQVOLT_CONFIG", "/from/pqvolt")
	t.Setenv("PQVOLT_PKCS11_PIN", "1234")
	t.Setenv("NVOLT_PKCS11_PIN", "")
	os.Unsetenv("NVOLT_PKCS11_PIN")
	t.Setenv("NVOLT_TPM_CAPS", "1")

	applyEnvAliases()

	for k, want := range map[string]string{
		"NVOLT_CONFIG":     "/from/pqvolt", // PQVOLT_* wins
		"NVOLT_PKCS11_PIN": "1234",         // alias-only value reaches NVOLT_*
		"NVOLT_TPM_CAPS":   "1",            // untouched without an alias
	} {
		if got := os.Getenv(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

func TestApplyEnvAliasesEmptyAliasIgnored(t *testing.T) {
	t.Setenv("NVOLT_CONFIG", "/from/nvolt")
	t.Setenv("PQVOLT_CONFIG", "")
	t.Setenv("PQVOLT_", "x") // bare prefix: no target name

	applyEnvAliases()

	if got := os.Getenv("NVOLT_CONFIG"); got != "/from/nvolt" {
		t.Errorf("NVOLT_CONFIG = %q, an empty PQVOLT_CONFIG must not clear it", got)
	}
	if _, ok := os.LookupEnv("NVOLT_"); ok {
		t.Error("bare PQVOLT_ must not create NVOLT_")
	}
}

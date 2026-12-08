package cli

import (
	"os"
	"strings"
)

// applyEnvAliases makes every non-empty PQVOLT_<NAME> also set NVOLT_<NAME>,
// overriding it (PQVOLT_* wins). The NVOLT_* names stay the ones the code
// (and the embedded C PKCS#11 module, and child processes) reads; PQVOLT_* is
// only an alias for the pqvolt product name. Called once at startup.
func applyEnvAliases() {
	const alias, canonical = "PQVOLT_", "NVOLT_"
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || v == "" || !strings.HasPrefix(k, alias) || len(k) == len(alias) {
			continue
		}
		_ = os.Setenv(canonical+strings.TrimPrefix(k, alias), v)
	}
}

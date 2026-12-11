//go:build pkcs11 || tpm_static

package cli

import (
	"strings"
	"testing"
)

// Under any name but pqvolt-dev the maintenance commands are absent, and
// their RunE refuses even when reached directly.
func TestPKCS11DevCommandsGatedByInstallName(t *testing.T) {
	for _, c := range pkcs11Cmd.Commands() {
		if c.Name() == "delete" || c.Name() == "relabel" {
			t.Fatalf("pkcs11 %s registered in a non-dev install", c.Name())
		}
	}
	err := pkcs11DeleteCmd.RunE(pkcs11DeleteCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "pqvolt-dev") {
		t.Fatalf("delete RunE: %v", err)
	}
	err = pkcs11RelabelCmd.RunE(pkcs11RelabelCmd, nil)
	if err == nil || !strings.Contains(err.Error(), "pqvolt-dev") {
		t.Fatalf("relabel RunE: %v", err)
	}
}

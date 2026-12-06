package keyprovider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// rc2 item 25 F: security(1) and the Secure Enclave helper run with a timeout.
func TestHelperTimeout(t *testing.T) {
	old := helperTimeout
	helperTimeout = 300 * time.Millisecond
	defer func() { helperTimeout = old }()
	dir := t.TempDir()
	hang := filepath.Join(dir, "hang")
	if err := os.WriteFile(hang, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	k := &keychainSealer{service: "s", account: "a", keychain: filepath.Join(dir, "kc"), security: hang}
	if _, _, err := k.run("", "find-generic-password"); err == nil || !strings.Contains(err.Error(), "did not finish within") {
		t.Fatalf("security: %v", err)
	}
	var out struct{}
	if err := runSEHelper(hang, nil, &out, "pubkey"); err == nil || !strings.Contains(err.Error(), "did not finish within") {
		t.Fatalf("se helper: %v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("timeout did not stop the helper")
	}
}

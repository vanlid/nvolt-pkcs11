//go:build !windows

package pkcs11

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestLockTokenStoreHelper holds the store lock for a while (child process).
func TestLockTokenStoreHelper(t *testing.T) {
	if os.Getenv("NVOLT_LOCK_HELPER") == "" {
		t.Skip("child of TestLockTokenStoreExcludesProcesses")
	}
	unlock, err := LockTokenStore()
	if err != nil {
		os.Exit(2)
	}
	_ = os.WriteFile(os.Getenv("NVOLT_LOCK_HELPER"), []byte("held"), 0o600)
	time.Sleep(1500 * time.Millisecond)
	unlock()
	os.Exit(0)
}

// Review 3: the migration/rotation lock excludes other processes and is
// re-entrant inside one process.
func TestLockTokenStoreExcludesProcesses(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WOLFPKCS11_TOKEN_PATH", filepath.Join(dir, "pkcs11"))
	held := filepath.Join(dir, "held")
	c := exec.Command(os.Args[0], "-test.run", "^TestLockTokenStoreHelper$")
	c.Env = append(os.Environ(), "NVOLT_LOCK_HELPER="+held)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Wait() }()
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(held); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	start := time.Now()
	unlock, err := LockTokenStore()
	if err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(start); waited < 500*time.Millisecond {
		t.Fatalf("got the lock after %v while another process held it", waited)
	}
	inner, err := LockTokenStore() // re-entrant
	if err != nil {
		t.Fatal(err)
	}
	inner()
	unlock()
}

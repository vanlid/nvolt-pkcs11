//go:build darwin

package keyprovider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Review focus 4: a missing or broken nvolt-se says how to build it, never
// a JSON decode error.
func TestSEHelperMissing(t *testing.T) {
	t.Setenv("NVOLT_SE_HELPER", "")
	t.Setenv("PATH", t.TempDir())
	_, _, err := NewSecureEnclaveKey(filepath.Join(t.TempDir(), "k.key"))
	if err == nil || !strings.Contains(err.Error(), "make pqvolt-se") {
		t.Fatalf("missing helper: %v", err)
	}
	if _, err := OpenSecureEnclaveKey(filepath.Join(t.TempDir(), "k.key")); err == nil || !strings.Contains(err.Error(), "make pqvolt-se") {
		t.Fatalf("missing helper (open): %v", err)
	}
}

func TestSEHelperNotExecutable(t *testing.T) {
	p := filepath.Join(t.TempDir(), "nvolt-se")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NVOLT_SE_HELPER", p)
	_, _, err := NewSecureEnclaveKey(filepath.Join(t.TempDir(), "k.key"))
	if err == nil || !strings.Contains(err.Error(), "make pqvolt-se") || !strings.Contains(err.Error(), "not executable") {
		t.Fatalf("non-executable helper: %v", err)
	}
	// Also when found in PATH rather than via the override.
	t.Setenv("NVOLT_SE_HELPER", "")
	t.Setenv("PATH", filepath.Dir(p))
	if _, _, err := NewSecureEnclaveKey(filepath.Join(t.TempDir(), "k.key")); err == nil || !strings.Contains(err.Error(), "make pqvolt-se") {
		t.Fatalf("non-executable helper in PATH: %v", err)
	}
}

func writeHelper(t *testing.T, script string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "nvolt-se")
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NVOLT_SE_HELPER", p)
}

func TestSEHelperGarbageOutput(t *testing.T) {
	writeHelper(t, "#!/bin/sh\necho 'this is not json'\n")
	_, _, err := NewSecureEnclaveKey(filepath.Join(t.TempDir(), "k.key"))
	if err == nil || !strings.Contains(err.Error(), "make pqvolt-se") || strings.Contains(err.Error(), "invalid character") {
		t.Fatalf("garbage output: %v", err)
	}
}

func TestSEHelperErrorJSON(t *testing.T) {
	writeHelper(t, "#!/bin/sh\necho '{\"error\":\"Secure Enclave is not available on this Mac\"}'\nexit 1\n")
	_, _, err := NewSecureEnclaveKey(filepath.Join(t.TempDir(), "k.key"))
	if err == nil || !strings.Contains(err.Error(), "Secure Enclave is not available on this Mac") {
		t.Fatalf("helper error: %v", err)
	}
}

func TestSEKeyRejectsBadPeer(t *testing.T) {
	writeHelper(t, "#!/bin/sh\necho '{\"shared_b64\":\"AAAA\"}'\n")
	blob := filepath.Join(t.TempDir(), "k.key")
	if err := os.WriteFile(blob, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	k, err := OpenSecureEnclaveKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Recover([]byte{4, 1, 2}); err == nil {
		t.Fatal("bad peer point accepted")
	}
}

// The helper was renamed pqvolt-se (rc2); an installed nvolt-se still works.
func TestFindSEHelperPrefersPqvoltSeFallsBackToNvoltSe(t *testing.T) {
	t.Setenv("NVOLT_SE_HELPER", "")
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	old := filepath.Join(dir, "nvolt-se")
	if err := os.WriteFile(old, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := findSEHelper()
	if err != nil || got != old {
		t.Fatalf("only nvolt-se installed: got %q, %v; want %q", got, err, old)
	}
	renamed := filepath.Join(dir, "pqvolt-se")
	if err := os.WriteFile(renamed, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err = findSEHelper()
	if err != nil || got != renamed {
		t.Fatalf("both installed: got %q, %v; want %q", got, err, renamed)
	}
}

func TestFindSEHelperMissingNamesPqvoltSe(t *testing.T) {
	t.Setenv("NVOLT_SE_HELPER", "")
	t.Setenv("PATH", t.TempDir())
	_, err := findSEHelper()
	if err == nil || !strings.Contains(err.Error(), "pqvolt-se not found") {
		t.Fatalf("missing helper: %v", err)
	}
}

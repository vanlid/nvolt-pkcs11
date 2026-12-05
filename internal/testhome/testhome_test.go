package testhome

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) { Main(m) }

func TestGuardIsActive(t *testing.T) {
	guard := os.Getenv(guardEnv)
	if guard == "" {
		t.Fatal("Main did not set up the guard")
	}
	if got, _ := os.UserHomeDir(); got != guard {
		t.Fatalf("os.UserHomeDir() = %q, want the guard %q", got, guard)
	}
}

func TestSetPointsEveryHomeSourceAtDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NVOLT_CONFIG", "/elsewhere")
	Set(t, dir)
	if got, _ := os.UserHomeDir(); got != dir {
		t.Fatalf("os.UserHomeDir() = %q, want %q", got, dir)
	}
	for name, f := range map[string]func() (string, error){"UserCacheDir": os.UserCacheDir, "UserConfigDir": os.UserConfigDir} {
		if got, err := f(); err != nil || !strings.HasPrefix(got, dir+string(filepath.Separator)) {
			t.Errorf("os.%s() = %q, %v; want a path under %q", name, got, err, dir)
		}
	}
	if v := os.Getenv("NVOLT_CONFIG"); v != "" {
		t.Errorf("NVOLT_CONFIG = %q after Set, want empty", v)
	}
}

// TestGuardFailsLoudly runs this test binary as a fresh process (no guard
// inherited) whose "real" home is a temp dir, with a test that writes to the
// default home without Set: the run must fail with the testhome message and
// the "real" home must stay empty.
func TestGuardFailsLoudly(t *testing.T) {
	if os.Getenv("NVOLT_TESTHOME_WRITER") == "1" {
		t.Skip("helper process")
	}
	realHome := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestWriteWithoutSet$", "-test.count=1")
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, guardEnv+"=") {
			env = append(env, kv)
		}
	}
	for k, v := range vars(realHome) {
		env = append(env, k+"="+v)
	}
	cmd.Env = append(env, "NVOLT_TESTHOME_WRITER=1")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "testhome: FAIL: tests wrote to the default home directory") {
		t.Fatalf("writing to the default home did not fail the run (err %v):\n%s", err, out)
	}
	if ents, _ := os.ReadDir(realHome); len(ents) != 0 {
		t.Fatalf("the real home was written to: %v", ents)
	}
}

func TestWriteWithoutSet(t *testing.T) {
	if os.Getenv("NVOLT_TESTHOME_WRITER") != "1" {
		t.Skip("helper process for TestGuardFailsLoudly")
	}
	home, _ := os.UserHomeDir()
	if err := os.MkdirAll(filepath.Join(home, ".nvolt"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".nvolt", "private_key.pem"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

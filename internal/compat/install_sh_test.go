package compat

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// runInstallSh runs install.sh against fake uname/curl: curl serves files
// from a fake release dir (asset + SHA256SUMS) and logs the URLs it fetched.
func runInstallSh(t *testing.T, unameS, unameM, asset string, env ...string) (installDir, curlLog, out string, err error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("install.sh is a POSIX shell script")
	}
	root := t.TempDir()
	bin := filepath.Join(root, "fakebin")
	rel := filepath.Join(root, "release")
	installDir = filepath.Join(root, "install")
	curlLog = filepath.Join(root, "curl.log")
	for _, d := range []string{bin, rel, installDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	payload := []byte("#!/bin/sh\necho fake-pqvolt\n")
	if err := os.WriteFile(filepath.Join(rel, asset), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	// A same-prefix asset in SHA256SUMS must not confuse the checksum step.
	other := []byte("other")
	sums := fmt.Sprintf("%x  %s\n%x  %s-tpm-static\n", sha256.Sum256(payload), asset, sha256.Sum256(other), asset)
	if err := os.WriteFile(filepath.Join(rel, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
		t.Fatal(err)
	}
	write := func(name, script string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("uname", fmt.Sprintf("#!/bin/sh\ncase \"$1\" in -s) echo %s;; -m) echo %s;; esac\n", unameS, unameM))
	// curl -fsSL <url> -o <file>
	write("curl", fmt.Sprintf(`#!/bin/sh
url="$2"; out="$4"
echo "$url" >> %q
cp %q/"$(basename "$url")" "$out"
`, curlLog, rel))

	cmd := exec.Command("sh", filepath.Join(repoRoot(t), "install.sh"))
	cmd.Env = append([]string{
		"PATH=" + bin + string(os.PathListSeparator) + "/usr/bin:/bin:/usr/sbin:/sbin",
		"HOME=" + root,
		"PQVOLT_INSTALL_DIR=" + installDir,
	}, env...)
	b, err := cmd.CombinedOutput()
	return installDir, curlLog, string(b), err
}

func TestInstallShUnixInstallsPqvoltAndNvoltSymlink(t *testing.T) {
	dir, logPath, out, err := runInstallSh(t, "Linux", "x86_64", "pqvolt-linux-amd64")
	if err != nil {
		t.Fatalf("install.sh: %v\n%s", err, out)
	}
	if st, err := os.Stat(filepath.Join(dir, "pqvolt")); err != nil || st.Mode().Perm()&0o111 == 0 {
		t.Fatalf("pqvolt not installed executable: %v\n%s", err, out)
	}
	target, err := os.Readlink(filepath.Join(dir, "nvolt"))
	if err != nil || target != "pqvolt" {
		t.Fatalf("nvolt alias: readlink = %q, %v; want symlink to pqvolt\n%s", target, err, out)
	}
	log, _ := os.ReadFile(logPath)
	if !strings.Contains(string(log), "/releases/latest/download/pqvolt-linux-amd64\n") {
		t.Errorf("downloaded %q, want the latest pqvolt-linux-amd64 asset", log)
	}
}

func TestInstallShReplacesOldNvoltBinaryWithAlias(t *testing.T) {
	// A second run over an old install: nvolt is a regular file first.
	dir, _, out, err := runInstallSh(t, "Darwin", "arm64", "pqvolt-darwin-arm64")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := os.Remove(filepath.Join(dir, "nvolt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nvolt"), []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Re-run into the same dir.
	cmdDir := dir
	_, _, out, err = runInstallSh(t, "Darwin", "arm64", "pqvolt-darwin-arm64", "PQVOLT_INSTALL_DIR="+cmdDir)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if target, err := os.Readlink(filepath.Join(dir, "nvolt")); err != nil || target != "pqvolt" {
		t.Fatalf("old nvolt binary not replaced by the alias: %q, %v", target, err)
	}
}

func TestInstallShWindowsCopiesNvoltExe(t *testing.T) {
	dir, logPath, out, err := runInstallSh(t, "MINGW64_NT-10.0", "x86_64", "pqvolt-windows-amd64.exe", "PQVOLT_TAG=dev", "NVOLT_TAG=v0-ignored")
	if err != nil {
		t.Fatalf("install.sh: %v\n%s", err, out)
	}
	main, err := os.ReadFile(filepath.Join(dir, "pqvolt.exe"))
	if err != nil {
		t.Fatalf("pqvolt.exe: %v\n%s", err, out)
	}
	st, err := os.Lstat(filepath.Join(dir, "nvolt.exe"))
	if err != nil || !st.Mode().IsRegular() {
		t.Fatalf("nvolt.exe must be a regular-file copy on Windows: %v", err)
	}
	if alias, _ := os.ReadFile(filepath.Join(dir, "nvolt.exe")); string(alias) != string(main) {
		t.Error("nvolt.exe differs from pqvolt.exe")
	}
	log, _ := os.ReadFile(logPath)
	if !strings.Contains(string(log), "/releases/download/dev/pqvolt-windows-amd64.exe\n") {
		t.Errorf("downloaded %q, want the dev tag (PQVOLT_TAG wins over NVOLT_TAG)", log)
	}
}

func TestInstallShNvoltTagStillWorks(t *testing.T) {
	_, logPath, out, err := runInstallSh(t, "Linux", "aarch64", "pqvolt-linux-arm64", "NVOLT_TAG=dev")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	log, _ := os.ReadFile(logPath)
	if !strings.Contains(string(log), "/releases/download/dev/pqvolt-linux-arm64\n") {
		t.Errorf("downloaded %q, want the dev tag via NVOLT_TAG", log)
	}
}

func TestInstallShRejectsBadChecksum(t *testing.T) {
	// Corrupt the asset after the sums were written: served bytes differ.
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	_, _, out, err := runInstallShCorrupt(t)
	if err == nil || !strings.Contains(out, "Checksum verification failed") {
		t.Fatalf("bad checksum accepted: %v\n%s", err, out)
	}
}

func runInstallShCorrupt(t *testing.T) (string, string, string, error) {
	t.Helper()
	// Same as runInstallSh but the fake curl flips the served binary.
	root := t.TempDir()
	bin := filepath.Join(root, "fakebin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	sums := fmt.Sprintf("%x  pqvolt-linux-amd64\n", sha256.Sum256([]byte("good")))
	if err := os.WriteFile(filepath.Join(root, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(bin, "uname"), []byte("#!/bin/sh\ncase \"$1\" in -s) echo Linux;; -m) echo x86_64;; esac\n"), 0o755)
	_ = os.WriteFile(filepath.Join(bin, "curl"), []byte(fmt.Sprintf(`#!/bin/sh
case "$2" in */SHA256SUMS) cp %q "$4";; *) echo bad > "$4";; esac
`, filepath.Join(root, "SHA256SUMS"))), 0o755)
	cmd := exec.Command("sh", filepath.Join(repoRoot(t), "install.sh"))
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + root, "PQVOLT_INSTALL_DIR=" + filepath.Join(root, "inst")}
	_ = os.MkdirAll(filepath.Join(root, "inst"), 0o755)
	b, err := cmd.CombinedOutput()
	return "", "", string(b), err
}

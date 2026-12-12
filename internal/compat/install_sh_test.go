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

// fakeCurlArgs parses a curl command line into url, out (-o) and w (-w).
// The output must be an absolute path: an older fake read "$4" as the
// output file, which with "-o file -w fmt" was "-w", and wrote a stray
// internal/compat/-w into the source tree (the cwd). The installer runs in
// the test's temp dir as well (cmd.Dir).
const fakeCurlArgs = `url=""; out=""; w=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift ;;
        -w) w="$2"; shift ;;
        http*) url="$1" ;;
    esac
    shift
done
case "$out" in
    /*) ;;
    *) echo "fake curl: output path must be absolute, got '$out'" >&2; exit 2 ;;
esac`

// runInstallSh runs install.sh against fake uname/curl: curl serves files
// from a fake release dir (asset + SHA256SUMS) and logs the URLs it fetched.
// Test-only env entries (not passed on): PATH_PREFIX=<dir>, EXTRA_ASSET=<name>
// (one more release file, listed in SHA256SUMS), EXTRA_BADSUM=<name> (one
// more release file whose SHA256SUMS line is wrong).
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
	for _, e := range env {
		k, name, _ := strings.Cut(e, "=")
		if k != "EXTRA_ASSET" && k != "EXTRA_BADSUM" {
			continue
		}
		body := []byte("#!/bin/sh\necho fake-" + name + "\n")
		if err := os.WriteFile(filepath.Join(rel, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		if k == "EXTRA_BADSUM" {
			sum = sha256.Sum256(other)
		}
		sums += fmt.Sprintf("%x  %s\n", sum, name)
	}
	if err := os.WriteFile(filepath.Join(rel, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
		t.Fatal(err)
	}
	write := func(name, script string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("uname", fmt.Sprintf("#!/bin/sh\ncase \"$1\" in -s) echo %s;; -m) echo %s;; esac\n", unameS, unameM))
	// curl [-fsSL|-sSL] -o <file> [-w '%{http_code}'] <url>: serves files
	// from rel; a missing one is a 404 (printed with -w, exit 22 with -f).
	write("curl", fmt.Sprintf(`#!/bin/sh
%s
echo "$url" >> %q
f=%q/"${url##*/}"
if [ -f "$f" ]; then
    cp "$f" "$out"
    [ -n "$w" ] && printf 200
    exit 0
fi
if [ -n "$w" ]; then printf 404; exit 0; fi
exit 22
`, fakeCurlArgs, curlLog, rel))

	// PATH_PREFIX=<dir> (test-only, not passed on) puts <dir> first in PATH.
	path := bin + string(os.PathListSeparator) + "/usr/bin:/bin:/usr/sbin:/sbin"
	var rest []string
	for _, e := range env {
		if p, ok := strings.CutPrefix(e, "PATH_PREFIX="); ok {
			path = p + string(os.PathListSeparator) + path
			continue
		}
		if strings.HasPrefix(e, "EXTRA_ASSET=") || strings.HasPrefix(e, "EXTRA_BADSUM=") {
			continue
		}
		rest = append(rest, e)
	}
	cmd := exec.Command("sh", filepath.Join(repoRoot(t), "install.sh"))
	cmd.Dir = root // never the source tree
	cmd.Env = append([]string{
		"PATH=" + path,
		"HOME=" + root,
		"PQVOLT_INSTALL_DIR=" + installDir,
	}, rest...)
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
	dir, logPath, out, err := runInstallSh(t, "MINGW64_NT-10.0", "x86_64", "pqvolt-windows-amd64.exe", "PQVOLT_TAG=v1.0.25.3-rc1", "NVOLT_TAG=dev")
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
	if !strings.Contains(string(log), "/releases/download/v1.0.25.3-rc1/pqvolt-windows-amd64.exe\n") {
		t.Errorf("downloaded %q, want the rc tag (PQVOLT_TAG wins over NVOLT_TAG)", log)
	}
}

// The dev build is installed as pqvolt-dev (its self-update follows dev),
// without the nvolt alias, and never over a release install.
func TestInstallShDevInstallsPqvoltDev(t *testing.T) {
	for _, tc := range []struct{ uname, arch, asset, exe string }{
		{"Linux", "x86_64", "pqvolt-linux-amd64", ""},
		{"MINGW64_NT-10.0", "x86_64", "pqvolt-windows-amd64.exe", ".exe"},
	} {
		dir, _, out, err := runInstallSh(t, tc.uname, tc.arch, tc.asset, "PQVOLT_TAG=dev")
		if err != nil {
			t.Fatalf("install.sh: %v\n%s", err, out)
		}
		if _, err := os.Stat(filepath.Join(dir, "pqvolt-dev"+tc.exe)); err != nil {
			t.Fatalf("pqvolt-dev%s not installed: %v\n%s", tc.exe, err, out)
		}
		for _, n := range []string{"pqvolt" + tc.exe, "nvolt" + tc.exe} {
			if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
				t.Errorf("dev install created %s", n)
			}
		}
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
%s
case "$url" in */SHA256SUMS) cp %q "$out";; *) echo bad > "$out";; esac
[ -n "$w" ] && printf 200
exit 0
`, fakeCurlArgs, filepath.Join(root, "SHA256SUMS"))), 0o755)
	cmd := exec.Command("sh", filepath.Join(repoRoot(t), "install.sh"))
	cmd.Dir = root // never the source tree
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "HOME=" + root, "PQVOLT_INSTALL_DIR=" + filepath.Join(root, "inst")}
	_ = os.MkdirAll(filepath.Join(root, "inst"), 0o755)
	b, err := cmd.CombinedOutput()
	return "", "", string(b), err
}

// A release from before the rename has only nvolt-<os>-<arch>: the pqvolt
// name 404s, the installer falls back, checks the checksum under the nvolt
// name and still installs pqvolt + the nvolt alias.
func TestInstallShFallsBackToNvoltAsset(t *testing.T) {
	dir, logPath, out, err := runInstallSh(t, "Linux", "x86_64", "nvolt-linux-amd64", "NVOLT_TAG=v1.0.24-p11")
	if err != nil {
		t.Fatalf("install.sh: %v\n%s", err, out)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "pqvolt")); err != nil || !strings.Contains(string(b), "fake-pqvolt") {
		t.Fatalf("pqvolt not installed from the nvolt asset: %v\n%s", err, out)
	}
	if target, err := os.Readlink(filepath.Join(dir, "nvolt")); err != nil || target != "pqvolt" {
		t.Fatalf("nvolt alias: %q, %v", target, err)
	}
	log, _ := os.ReadFile(logPath)
	want := "/releases/download/v1.0.24-p11/pqvolt-linux-amd64\n" + "https://github.com/pqvolt/pqvolt/releases/download/v1.0.24-p11/nvolt-linux-amd64\n"
	if !strings.Contains(string(log), want) {
		t.Errorf("download order %q, want pqvolt then nvolt", log)
	}
}

// The closing "Version:" line must come from the binary just installed, not
// from an older pqvolt that comes first in PATH (found with 1.0.25.2: it
// printed the old rc2 version). The installer also warns about the older one.
func TestInstallShVersionFromInstalledBinary(t *testing.T) {
	old := t.TempDir()
	if err := os.WriteFile(filepath.Join(old, "pqvolt"), []byte("#!/bin/sh\necho old-pqvolt\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, _, out, err := runInstallSh(t, "Linux", "x86_64", "pqvolt-linux-amd64", "PATH_PREFIX="+old)
	if err != nil {
		t.Fatalf("install.sh: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Version: fake-pqvolt") || strings.Contains(out, "Version: old-pqvolt") {
		t.Errorf("version line not from the installed binary:\n%s", out)
	}
	if !strings.Contains(out, "Another pqvolt comes first in PATH: "+filepath.Join(old, "pqvolt")) {
		t.Errorf("no warning about the older pqvolt first in PATH:\n%s", out)
	}
}

// Installed into a dir that is on PATH: no warning, the usual hint.
func TestInstallShInstallDirOnPath(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	_, _, out, err := runInstallSh(t, "Linux", "x86_64", "pqvolt-linux-amd64", "PQVOLT_INSTALL_DIR="+dir, "PATH_PREFIX="+dir)
	if err != nil {
		t.Fatalf("install.sh: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Version: fake-pqvolt") || !strings.Contains(out, "Get started by running") || strings.Contains(out, "WARN") {
		t.Errorf("unexpected output for an install dir on PATH:\n%s", out)
	}
}

// U16: on macOS the Secure Enclave helper pqvolt-se-darwin-<arch> is
// installed as pqvolt-se next to pqvolt (checksum-verified, fail closed); a
// release without it installs pqvolt only, with a note; Linux never fetches it.
func TestInstallShMacInstallsSEHelper(t *testing.T) {
	dir, logPath, out, err := runInstallSh(t, "Darwin", "arm64", "pqvolt-darwin-arm64", "EXTRA_ASSET=pqvolt-se-darwin-arm64")
	if err != nil {
		t.Fatalf("install.sh: %v\n%s", err, out)
	}
	b, err := os.ReadFile(filepath.Join(dir, "pqvolt-se"))
	if err != nil || !strings.Contains(string(b), "fake-pqvolt-se-darwin-arm64") {
		t.Fatalf("pqvolt-se not installed from pqvolt-se-darwin-arm64: %v\n%s", err, out)
	}
	if st, _ := os.Stat(filepath.Join(dir, "pqvolt-se")); st.Mode().Perm() != 0o755 {
		t.Errorf("pqvolt-se mode = %v", st.Mode())
	}
	log, _ := os.ReadFile(logPath)
	if strings.Count(string(log), "/SHA256SUMS\n") != 1 {
		t.Errorf("SHA256SUMS fetched %d times, want once:\n%s", strings.Count(string(log), "/SHA256SUMS\n"), log)
	}

	// Older release: no helper asset.
	dir, _, out, err = runInstallSh(t, "Darwin", "x86_64", "pqvolt-darwin-amd64")
	if err != nil {
		t.Fatalf("install.sh without a helper asset: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "pqvolt")); err != nil {
		t.Fatalf("pqvolt not installed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "pqvolt-se")); err == nil {
		t.Error("pqvolt-se installed although the release has none")
	}
	if !strings.Contains(out, "pqvolt-se-darwin-amd64 not found in this release") {
		t.Errorf("no note about the missing helper:\n%s", out)
	}

	// Linux: never asked for.
	_, logPath, out, err = runInstallSh(t, "Linux", "x86_64", "pqvolt-linux-amd64", "EXTRA_ASSET=pqvolt-se-darwin-amd64")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if log, _ := os.ReadFile(logPath); strings.Contains(string(log), "pqvolt-se") {
		t.Errorf("Linux install fetched the helper:\n%s", log)
	}
}

// A helper whose checksum does not match stops the install before anything
// is installed (pqvolt included).
func TestInstallShMacRefusesABadSEHelper(t *testing.T) {
	dir, _, out, err := runInstallSh(t, "Darwin", "arm64", "pqvolt-darwin-arm64", "EXTRA_BADSUM=pqvolt-se-darwin-arm64")
	if err == nil || !strings.Contains(out, "Checksum verification failed") {
		t.Fatalf("bad helper checksum accepted: %v\n%s", err, out)
	}
	for _, n := range []string{"pqvolt", "pqvolt-se", "nvolt"} {
		if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
			t.Errorf("%s installed although the helper failed its checksum", n)
		}
	}
}

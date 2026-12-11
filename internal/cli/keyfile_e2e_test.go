package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/sshtest"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/types"
)

// TestKeyFileIdentityEndToEnd drives the built binary, each step its own
// process, on a local (v1) vault shared by two temp homes: machine B (a
// generated RSA key) creates the vault and pushes; machine A takes an SSH
// key as its identity (machine init --privkey, referenced in place), joins,
// is granted by B (classical-only wrap for EC/X25519, v1 wrap for RSA),
// runs, pushes for both, upgrades with the software sealer (keyed from the
// SSH key), and both machines still read everything. The SSH key file is
// never changed.
func TestKeyFileIdentityEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary; skipped in -short")
	}
	if runtime.GOOS == "windows" {
		t.Skip("uses sh -c in run")
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "pqvolt")
	build := exec.Command("go", "build", "-o", bin, "./cmd/nvolt")
	build.Dir = filepath.Join("..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	for _, tc := range []struct{ kind, pass, wantAlg string }{
		{sshtest.RSA2048, "", ""},
		{sshtest.P256, "", "p256-ecdh"},
		{sshtest.Ed25519, "", "x25519"},
		{sshtest.Ed25519, "hunter2", "x25519"},
	} {
		t.Run(tc.kind+map[bool]string{true: "-encrypted", false: ""}[tc.pass != ""], func(t *testing.T) {
			keyFileE2E(t, bin, tc.kind, tc.pass, tc.wantAlg)
		})
	}
}

func keyFileE2E(t *testing.T, bin, kind, pass, wantAlg string) {
	dir := t.TempDir()
	project := filepath.Join(dir, "project")
	homeA, homeB := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, d := range []string{project, homeA, homeB} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sshDir := filepath.Join(dir, "ssh")
	os.MkdirAll(sshDir, 0o700)
	keyPath, _ := sshtest.Write(t, sshDir, "id_"+kind, kind, pass)
	before := sshtest.Snapshot(t, keyPath)

	run := func(home, stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = project
		cmd.Env = append(os.Environ(), "HOME="+home, "NVOLT_CONFIG="+filepath.Join(home, ".nvolt"),
			"PQVOLT_CONFIG=", "NO_COLOR=1", "NVOLT_SSH_KEY_PASSPHRASE=")
		if home == homeA {
			// pqvolt's own credentials, which `run` must not hand on.
			cmd.Env = append(cmd.Env, "NVOLT_PKCS11_PIN=4321", "PQVOLT_PKCS11_PIN=4321")
			if pass != "" {
				cmd.Env = append(cmd.Env, "NVOLT_SSH_KEY_PASSPHRASE="+pass, "PQVOLT_SSH_KEY_PASSPHRASE="+pass)
			}
		}
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		t.Logf("$ [%s] pqvolt %s\n%s", filepath.Base(home), strings.Join(args, " "), out)
		if err != nil {
			t.Fatalf("pqvolt %s: %v", strings.Join(args, " "), err)
		}
		return string(out)
	}
	machineID := func(home string) string {
		var mi types.MachineInfo
		b, err := os.ReadFile(filepath.Join(home, ".nvolt", "machines", "machine-info.json"))
		if err != nil {
			t.Fatal(err)
		}
		json.Unmarshal(b, &mi)
		return mi.ID
	}
	wrapOf := func(env, id string) map[string]any {
		var w map[string]any
		b, err := os.ReadFile(vault.GetVaultPaths(filepath.Join(project, ".nvolt"), "").GetWrappedKeyPath(env, id))
		if err != nil {
			t.Fatal(err)
		}
		json.Unmarshal(b, &w)
		return w
	}

	// B: plain RSA machine, creates the vault.
	run(homeB, "", "machine", "init", "--name", "bee")
	run(homeB, "", "init", "--unsigned")
	run(homeB, "", "push", "-k", "FOO=bar")

	// A: the SSH key is the identity.
	out := run(homeA, "", "machine", "init", "--name", "ay", "--privkey", keyPath)
	if !strings.Contains(out, "same key is now used for SSH and the vault") {
		t.Fatalf("no note:\n%s", out)
	}
	run(homeA, "", "join")
	idA := machineID(homeA)
	vm, err := os.ReadFile(vault.GetVaultPaths(filepath.Join(project, ".nvolt"), "").GetMachineInfoPath(idA))
	if err != nil || strings.Contains(string(vm), keyPath) {
		t.Fatalf("vault machine record leaks the key path or is missing: %v\n%s", err, vm)
	}

	// B grants A (v1 vault, A has no ML-KEM key).
	run(homeB, "y\n", "machine", "grant", idA, "-e", "default")
	w := wrapOf("default", idA)
	if wantAlg == "" {
		if _, ok := w["version"]; ok && w["version"] != float64(1) {
			t.Fatalf("RSA without pq should get a v1 wrap: %v", w)
		}
	} else {
		cl, _ := w["classical"].(map[string]any)
		if w["scheme"] != "classical-v1" || cl["alg"] != wantAlg || w["pq"] != nil {
			t.Fatalf("want a classical-only %s wrap, got %v", wantAlg, w)
		}
	}
	out = run(homeA, "", "run", "-c", `printf 'got:%s\n' "$FOO"`)
	if !strings.Contains(out, "got:bar") {
		t.Fatalf("A cannot read FOO:\n%s", out)
	}
	out = run(homeA, "", "run", "-c", `printf 'leak:%s|%s|%s|%s:end\n' "$NVOLT_SSH_KEY_PASSPHRASE" "$PQVOLT_SSH_KEY_PASSPHRASE" "$NVOLT_PKCS11_PIN" "$PQVOLT_PKCS11_PIN"`)
	if !strings.Contains(out, "leak:|||:end") {
		t.Fatalf("the child of run sees pqvolt's credentials:\n%s", out)
	}

	// A pushes (rewraps for both), B reads it.
	run(homeA, "", "push", "-k", "BAR=baz")
	if out := run(homeB, "", "run", "-c", `printf 'got:%s:%s\n' "$FOO" "$BAR"`); !strings.Contains(out, "got:bar:baz") {
		t.Fatalf("B cannot read A's push:\n%s", out)
	}

	// A upgrades with the software sealer keyed from the SSH key.
	run(homeA, "", "machine", "upgrade", "--sealer", "software")
	if w := wrapOf("default", idA); w["scheme"] != "hybrid-v1" {
		t.Fatalf("after upgrade A's wrap should be hybrid: %v", w)
	}
	run(homeA, "", "push", "-k", "AFTER=up")
	if out := run(homeA, "", "run", "-c", `printf 'got:%s:%s:%s\n' "$FOO" "$BAR" "$AFTER"`); !strings.Contains(out, "got:bar:baz:up") {
		t.Fatalf("A after upgrade:\n%s", out)
	}
	if out := run(homeB, "", "run", "-c", `printf 'got:%s\n' "$AFTER"`); !strings.Contains(out, "got:up") {
		t.Fatalf("B after A's upgrade:\n%s", out)
	}
	sshtest.AssertUntouched(t, keyPath, before)
}

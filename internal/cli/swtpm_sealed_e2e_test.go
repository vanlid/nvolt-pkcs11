//go:build linux && (pkcs11 || tpm_static)

package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// TestSwtpmCLISealedSeedVaultCopy (item 20G) drives the published sealed seed
// on the real swtpm token with the built binary, each step a separate
// process:
//
//   - TPM machine A (P-256 default key) creates a local vault and pushes;
//   - `machine upgrade --sealer tpm --publish-sealed`: machines/<id>.json
//     carries pq.sealed_seed (sealer tpm, bound NVPQ2 blob), identical to the
//     local cache;
//   - local cache and machine-info.json copy deleted: `run` unseals the
//     vault copy and rewrites the cache;
//   - a fresh NVOLT_CONFIG home on the same token: machine init --pkcs11 +
//     join adopt the vault identity, `run` works from the vault copy alone;
//   - tampered vault copy (no local copies): `run` is refused, and works
//     again once the vault copy is restored.
func TestSwtpmCLISealedSeedVaultCopy(t *testing.T) {
	mod, pin := hsmtest.Swtpm(t)
	if testing.Short() {
		t.Skip("builds the binary; skipped in -short")
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "nvolt")
	build := exec.Command("go", "build", "-tags", swtpmCLITags, "-o", bin, "./cmd/nvolt")
	build.Dir = filepath.Join("..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build -tags %q: %v\n%s", swtpmCLITags, err, out)
	}
	store, err := os.MkdirTemp("/tmp", "nvt-seal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(store) })
	vaultDir := filepath.Join(tmp, "project")
	homeA, homeC := filepath.Join(tmp, "a"), filepath.Join(tmp, "c")
	for _, d := range []string{vaultDir, homeA, homeC} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	envFor := func(home string) []string {
		var env []string
		for _, e := range os.Environ() {
			if !strings.HasPrefix(e, "WOLFPKCS11_TOKEN_PATH=") && !strings.HasPrefix(e, "NVOLT_CONFIG=") {
				env = append(env, e)
			}
		}
		return append(env, "HOME="+home, "NVOLT_CONFIG="+filepath.Join(home, ".nvolt"),
			"WOLFPKCS11_TOKEN_PATH="+store, "NVOLT_PKCS11_PIN="+pin, "NO_COLOR=1")
	}
	exe := func(home string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Dir = vaultDir
		cmd.Env = envFor(home)
		out, err := cmd.CombinedOutput()
		t.Logf("$ [%s] nvolt %s\n%s", filepath.Base(home), strings.Join(args, " "), out)
		return string(out), err
	}
	run := func(home string, args ...string) string {
		t.Helper()
		out, err := exe(home, args...)
		if err != nil {
			t.Fatalf("nvolt %s: %v", strings.Join(args, " "), err)
		}
		return out
	}
	const secretCmd = `printf 'got:%s\n' "$SEAL_FOO"`

	token := swtpmCLIToken(t, bin, envFor(homeA), vaultDir, mod)
	run(homeA, "pkcs11", "generate", "--pkcs11-module", mod, "--token", token, "--label", "nvolt-seal", "--pkcs11-pin-mode", "env")
	enroll := []string{"--pkcs11", "--pkcs11-module", mod, "--pkcs11-uri", "pkcs11:token=" + token + ";id=%01;type=private", "--pkcs11-pin-mode", "env"}
	run(homeA, append([]string{"machine", "init"}, enroll...)...)
	run(homeA, "init", "--unsigned")
	run(homeA, "push", "-k", "SEAL_FOO=bar")
	run(homeA, "machine", "upgrade", "--sealer", "tpm", "--publish-sealed")

	id := readHomeMachineInfo(t, homeA).ID
	machineFile := filepath.Join(vaultDir, ".nvolt", ".nvolt", "machines", id+".json")
	published := func() *types.SealedSeed {
		t.Helper()
		data, err := os.ReadFile(machineFile)
		if err != nil {
			t.Fatal(err)
		}
		var m types.MachineInfo
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		if m.PQ == nil || m.PQ.SealedSeed == nil {
			t.Fatalf("%s has no pq.sealed_seed:\n%s", machineFile, data)
		}
		return m.PQ.SealedSeed
	}
	ss := published()
	blob, err := base64.StdEncoding.DecodeString(ss.Blob)
	if err != nil || ss.V != 1 || ss.Sealer != "tpm" || !seal.IsBound(blob) {
		t.Fatalf("published sealed seed: v %d sealer %q bound %v err %v", ss.V, ss.Sealer, seal.IsBound(blob), err)
	}
	cacheA := filepath.Join(homeA, ".nvolt", "pq", id+".sealed")
	if local, err := os.ReadFile(cacheA); err != nil || !bytes.Equal(local, blob) {
		t.Fatalf("local cache differs from the vault copy (%v)", err)
	}

	// Local cache and machine-info.json copy gone: the vault copy unseals.
	dropLocalCopies(t, homeA, id)
	if out := run(homeA, "run", "-c", secretCmd); !strings.Contains(out, "got:bar") {
		t.Fatalf("run from the vault copy:\n%s", out)
	}
	if local, err := os.ReadFile(cacheA); err != nil || !bytes.Equal(local, blob) {
		t.Fatalf("local cache not rewritten from the vault copy (%v)", err)
	}

	// Fresh home, same TPM token: adopt the vault identity, unseal the vault copy.
	run(homeC, append([]string{"machine", "init"}, enroll...)...)
	run(homeC, "join", "--adopt-identity") // ./.nvolt: adoption needs confirmation
	if got := readHomeMachineInfo(t, homeC).ID; got != id {
		t.Fatalf("fresh home has machine ID %q, want the vault's %q", got, id)
	}
	if out := run(homeC, "run", "-c", secretCmd); !strings.Contains(out, "got:bar") {
		t.Fatalf("fresh home run:\n%s", out)
	}

	// Tampered vault copy, no local copies: refused; restored: works again.
	orig, err := os.ReadFile(machineFile)
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte{}, blob...)
	bad[len(bad)-1] ^= 1
	tampered := bytes.Replace(orig, []byte(ss.Blob), []byte(base64.StdEncoding.EncodeToString(bad)), 1)
	if bytes.Equal(tampered, orig) {
		t.Fatal("could not tamper with the vault copy")
	}
	if err := os.WriteFile(machineFile, tampered, 0o644); err != nil {
		t.Fatal(err)
	}
	dropLocalCopies(t, homeC, id)
	if out, err := exe(homeC, "run", "-c", secretCmd); err == nil || strings.Contains(out, "got:bar") {
		t.Fatalf("run with a tampered vault copy succeeded (err %v):\n%s", err, out)
	}
	if err := os.WriteFile(machineFile, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	if out := run(homeC, "run", "-c", secretCmd); !strings.Contains(out, "got:bar") {
		t.Fatalf("run after restoring the vault copy:\n%s", out)
	}
}

// dropLocalCopies deletes a home's sealed-seed cache and the published copy
// in its machine-info.json (other fields kept as they are).
func dropLocalCopies(t *testing.T, home, id string) {
	t.Helper()
	if err := os.Remove(filepath.Join(home, ".nvolt", "pq", id+".sealed")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	p := filepath.Join(home, ".nvolt", "machines", "machine-info.json")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var mi map[string]any
	if err := json.Unmarshal(data, &mi); err != nil {
		t.Fatal(err)
	}
	if pq, ok := mi["pq"].(map[string]any); ok {
		delete(pq, "sealed_seed")
	}
	if data, err = json.MarshalIndent(mi, "", "  "); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

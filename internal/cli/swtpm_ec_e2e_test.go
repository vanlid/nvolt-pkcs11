//go:build linux && (pkcs11 || tpm_static)

package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/pkg/types"
)

// TestSwtpmCLIECEndToEnd drives the rc2 items 19-20 flow for a TPM EC
// machine with the built binary, each step a separate process, under the
// test's loader tags (purego or tpm_static):
//
//   - software machine B creates a local v1 vault and pushes a secret;
//   - TPM machine A: `pkcs11 generate` on an empty token (default type: EC
//     P-256; --key-type p384 for the P-384 run), `machine init --pkcs11`
//     (key_type from the token key), `join`;
//   - B grants A: a classical-only wrap (classical-v1, no ML-KEM, item 20F);
//   - A runs and pushes (classical-only wraps keep working for A);
//   - A `machine upgrade --sealer tpm`: its wrap becomes hybrid-v1;
//   - B pushes again (hybrid wrap for A), A runs and sees everything.
//
// Each run gets its own token store (generate only works on an empty token)
// under a short /tmp path (wolfPKCS11 2.2's 64-byte store path limit).
func TestSwtpmCLIECEndToEnd(t *testing.T) {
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
	for _, c := range []struct{ name, keyType, wantDesc string }{
		{"p256-default", "", "EC P-256"},
		{"p384", "p384", "EC P-384"},
	} {
		t.Run(c.name, func(t *testing.T) {
			swtpmECRound(t, bin, mod, pin, c.keyType, c.wantDesc)
		})
	}
}

func swtpmECRound(t *testing.T, bin, mod, pin, keyType, wantDesc string) {
	tmp := t.TempDir()
	store, err := os.MkdirTemp("/tmp", "nvt-ec")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(store) })
	vaultDir := filepath.Join(tmp, "project")
	homeA, homeB := filepath.Join(tmp, "a"), filepath.Join(tmp, "b")
	for _, d := range []string{vaultDir, homeA, homeB} {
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
	run := func(home, stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = vaultDir
		cmd.Env = envFor(home)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		t.Logf("$ [%s] nvolt %s\n%s", filepath.Base(home), strings.Join(args, " "), out)
		if err != nil {
			t.Fatalf("nvolt %s: %v", strings.Join(args, " "), err)
		}
		return string(out)
	}
	wrapScheme := func(id string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(vaultDir, ".nvolt", ".nvolt", "wrapped_keys", "default", id+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var w struct {
			Version int    `json:"version"`
			Scheme  string `json:"scheme"`
		}
		if err := json.Unmarshal(data, &w); err != nil {
			t.Fatal(err)
		}
		return w.Scheme
	}

	// B: software machine, v1 vault.
	run(homeB, "", "machine", "init", "--name", "soft-b")
	run(homeB, "", "init", "--unsigned")
	run(homeB, "", "push", "-k", "EC_FOO=bar")

	// A: TPM EC key on an empty token.
	token := swtpmCLIToken(t, bin, envFor(homeA), vaultDir, mod)
	gen := []string{"pkcs11", "generate", "--pkcs11-module", mod, "--token", token, "--label", "nvolt-ec", "--pkcs11-pin-mode", "env"}
	if keyType != "" {
		gen = append(gen, "--key-type", keyType)
	}
	out := run(homeA, "", gen...)
	if !strings.Contains(out, "Created "+wantDesc) {
		t.Fatalf("generate did not create %s:\n%s", wantDesc, out)
	}
	if keyType == "" && !strings.Contains(out, "default for new keys") {
		t.Fatalf("default key type not reported:\n%s", out)
	}
	// A second generate on the now non-empty token is refused.
	cmd := exec.Command(bin, gen...)
	cmd.Dir, cmd.Env = vaultDir, envFor(homeA)
	if o, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(o), "already holds a key") {
		t.Fatalf("generate on a non-empty token: %v\n%s", err, o)
	}
	list := run(homeA, "", "pkcs11", "list", "--pkcs11-module", mod)
	// Pre-login the TPM token hides EC curves (wolfPKCS11 crashes on reading
	// them, see pkcs11.KeyTypeECHidden).
	if !strings.Contains(list, "EC (curve hidden until login)") || !strings.Contains(list, "usable by pqvolt: yes") {
		t.Fatalf("pkcs11 list does not show a usable %s key:\n%s", wantDesc, list)
	}

	uri := "pkcs11:token=" + token + ";id=%01;type=private"
	run(homeA, "", "machine", "init", "--pkcs11", "--pkcs11-module", mod, "--pkcs11-uri", uri, "--pkcs11-pin-mode", "env")
	miA := readHomeMachineInfo(t, homeA)
	wantKT := keyType
	if wantKT == "" {
		wantKT = "p256"
	}
	if miA.KeyType != wantKT || miA.PQ != nil || miA.KeySource == nil || miA.KeySource.OAEPMode != "" {
		t.Fatalf("machine-info: key_type %q pq %v source %+v", miA.KeyType, miA.PQ, miA.KeySource)
	}
	run(homeA, "", "join")

	// B grants A: classical-only wrap (v1 vault, A has no ML-KEM key).
	run(homeB, "y\n", "machine", "grant", miA.ID, "-e", "default")
	if s := wrapScheme(miA.ID); s != "classical-v1" {
		t.Fatalf("grant wrote scheme %q for the EC machine, want classical-v1", s)
	}
	out = run(homeA, "", "run", "-c", `printf 'got:%s\n' "$EC_FOO"`)
	if !strings.Contains(out, "got:bar") {
		t.Fatalf("A run (classical-only):\n%s", out)
	}
	run(homeA, "", "push", "-k", "EC_FROM_A=tpm")
	out = run(homeB, "", "run", "-c", `printf 'got:%s\n' "$EC_FROM_A"`)
	if !strings.Contains(out, "got:tpm") {
		t.Fatalf("B run after A's push:\n%s", out)
	}

	// A upgrades: ML-KEM seed sealed under a TPM AES key; wrap becomes hybrid.
	run(homeA, "", "machine", "upgrade", "--sealer", "tpm")
	if s := wrapScheme(miA.ID); s != "hybrid-v1" {
		t.Fatalf("after machine upgrade A's wrap scheme is %q, want hybrid-v1", s)
	}
	if mi := readHomeMachineInfo(t, homeA); mi.PQ == nil || mi.KeySource.PQSealer != "tpm" || mi.KeyType != wantKT {
		t.Fatalf("machine-info after upgrade: %+v", mi)
	}
	run(homeB, "", "push", "-k", "EC_AFTER=hybrid")
	if s := wrapScheme(miA.ID); s != "hybrid-v1" {
		t.Fatalf("B's push wrote scheme %q for the upgraded EC machine", s)
	}
	out = run(homeA, "", "run", "-c", `printf 'got:%s:%s:%s\n' "$EC_FOO" "$EC_FROM_A" "$EC_AFTER"`)
	if !strings.Contains(out, "got:bar:tpm:hybrid") {
		t.Fatalf("A run after upgrade:\n%s", out)
	}
}

func readHomeMachineInfo(t *testing.T, home string) *types.MachineInfo {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(home, ".nvolt", "machines", "machine-info.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mi types.MachineInfo
	if err := json.Unmarshal(data, &mi); err != nil {
		t.Fatal(err)
	}
	return &mi
}

//go:build linux && pkcs11

package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
)

// TestSwtpmCLILegacyHybridMigration (rc2 item 24 C, amendments 3/3c): a
// hybrid machine whose token store and pq seal key were made by the REAL rc1
// module (NVOLT_RC1_MODULE, connected to swtpm by NVOLT_TPM_SHIM) is migrated
// by this build:
//   - the first command migrates the store (one line, backup) and, with
//     --rotate-pq, rotates the pq keypair; an injected vault failure leaves
//     the machine working on its old key, and the first vault decrypt deletes
//     the backup;
//   - `machine upgrade --rotate-pq` then rotates: new pq fingerprint, the
//     machine still decrypts, another machine (software key) still works and
//     grants with the new key;
//   - a vault outside ./.nvolt and ~/.nvolt/orgs keeps the old key: a clear
//     error names the machine and the re-grant command; `machine upgrade
//     --republish-pq` there plus a re-grant fixes it;
//   - an old copy of the home (token store + old sealed seed) with the old
//     PIN cannot open the new wraps, and cannot unseal the new sealed seed.
//
// Two binaries embed the modules (tpm_embed): binRC1 the rc1 module, binNew
// this tree's module. Run with scripts/swtpm-ci-tests.sh legacy.
func TestSwtpmCLILegacyHybridMigration(t *testing.T) {
	_, pin := hsmtest.Swtpm(t)
	rc1, shim := os.Getenv("NVOLT_RC1_MODULE"), os.Getenv("NVOLT_TPM_SHIM")
	if rc1 == "" || shim == "" {
		t.Skip("needs NVOLT_RC1_MODULE and NVOLT_TPM_SHIM (scripts/swtpm-ci-tests.sh legacy)")
	}
	if testing.Short() {
		t.Skip("builds two binaries; skipped in -short")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	tmp, err := os.MkdirTemp("", "lhm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })
	binRC1, binNew := filepath.Join(tmp, "pqvolt-rc1"), filepath.Join(tmp, "pqvolt-new")
	buildEmbedding(t, root, rc1, binRC1)
	buildEmbedding(t, root, "", binNew)

	homeA, homeB := filepath.Join(tmp, "a"), filepath.Join(tmp, "b")
	vault1, vault2 := filepath.Join(tmp, "project"), filepath.Join(tmp, "other")
	for _, d := range []string{homeA, homeB, vault1, vault2} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	envFor := func(home, bin string, extra ...string) []string {
		var env []string
		for _, kv := range os.Environ() {
			switch strings.SplitN(kv, "=", 2)[0] {
			case "HOME", "NVOLT_CONFIG", "PQVOLT_CONFIG", "WOLFPKCS11_TOKEN_PATH", "LD_PRELOAD":
				continue
			}
			env = append(env, kv)
		}
		env = append(env, "HOME="+home, "NVOLT_CONFIG="+filepath.Join(home, ".nvolt"), "NVOLT_PKCS11_PIN="+pin,
			"NO_COLOR=1", "WOLFPKCS11_TOKEN_PATH=", "NVOLT_SHIM_TPM_PORT=2321")
		if bin == binRC1 {
			env = append(env, "LD_PRELOAD="+shim)
		}
		return append(env, extra...)
	}
	exe := func(bin, home, dir, stdin string, extra []string, args ...string) (string, error) {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		cmd.Env = envFor(home, bin, extra...)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		t.Logf("$ [%s %s] %s %s\n%s", filepath.Base(home), filepath.Base(dir), filepath.Base(bin), strings.Join(args, " "), out)
		return string(out), err
	}
	run := func(bin, home, dir, stdin string, extra []string, args ...string) string {
		t.Helper()
		out, err := exe(bin, home, dir, stdin, extra, args...)
		if err != nil {
			t.Fatalf("%s %s: %v", filepath.Base(bin), strings.Join(args, " "), err)
		}
		return out
	}
	show := `printf 'got:%s:%s:%s\n' "$MIG_A" "$MIG_B" "$MIG_C"`

	// 1. rc1 era: A's token key, vault1, hybrid with the tpm sealer; B is a
	// software machine in vault1 (granted by A) and owns vault2 (grants A).
	run(binNew, homeB, vault1, "", nil, "machine", "init", "--name", "soft-b")
	uri := "pkcs11:token=wolfPKCS11;id=%63;type=private"
	enroll := []string{"--pkcs11", "--pkcs11-module", "embedded", "--pkcs11-uri", uri, "--pkcs11-pin-mode", "env"}
	run(binRC1, homeA, vault1, "", nil, "pkcs11", "generate", "--pkcs11-module", "embedded", "--token", "wolfPKCS11",
		"--label", "nvolt-lhm", "--id", "63", "--bits", "2048", "--pkcs11-pin-mode", "env")
	// rc1-era vaults are unsigned (binRC1 is today's code with the rc1 module).
	run(binRC1, homeA, vault1, "", nil, append([]string{"init", "--unsigned"}, enroll...)...)
	run(binRC1, homeA, vault1, "", nil, "push", "-k", "MIG_A=one")
	run(binRC1, homeA, vault1, "", nil, "machine", "upgrade", "--sealer", "tpm")
	run(binRC1, homeA, vault1, "", nil, "push", "-k", "MIG_B=two")
	miA := readHomeMachineInfo(t, homeA)
	miB := readHomeMachineInfo(t, homeB)
	if miA.PQ == nil || miA.KeySource.PQSealer != "tpm" {
		t.Fatalf("rc1-era A is not hybrid with the tpm sealer: %+v", miA)
	}
	run(binNew, homeB, vault1, "", nil, "join")
	run(binRC1, homeA, vault1, "y\n", nil, "machine", "grant", miB.ID, "-e", "default")
	run(binNew, homeB, vault2, "", nil, "init", "--unsigned")
	run(binNew, homeB, vault2, "", nil, "push", "-k", "MIG_A=v2")
	run(binRC1, homeA, vault2, "", nil, "join")
	run(binNew, homeB, vault2, "y\n", nil, "machine", "grant", miA.ID, "-e", "default")
	if out := run(binRC1, homeA, vault2, "", nil, "run", "-c", show); !strings.Contains(out, "got:v2::") {
		t.Fatalf("rc1-era A in vault2:\n%s", out)
	}
	oldHome := filepath.Join(tmp, "a-old")
	copyTree(t, homeA, oldHome)

	// 2. First rc2 command: migration + rotation that fails in every vault.
	out := run(binNew, homeA, vault1, "", []string{"NVOLT_TEST_INJECT_UPGRADE_FAILURE=1"}, "run", "--rotate-pq", "-c", show)
	for _, want := range []string{"Migrated the TPM token store to the TPM-checked PIN scheme", "Rotating the post-quantum key of machine " + miA.ID,
		"post-quantum key rotation failed", "got:one:two:", "Deleted the pre-migration TPM token backup"} {
		if !strings.Contains(out, want) {
			t.Fatalf("first rc2 run: missing %q in:\n%s", want, out)
		}
	}
	if mi := readHomeMachineInfo(t, homeA); mi.PQ.Fingerprint != miA.PQ.Fingerprint {
		t.Fatal("a failed rotation changed the published pq key")
	}
	store := filepath.Join(homeA, ".nvolt", "pkcs11")
	if m, _ := filepath.Glob(store + ".backup-pre-tpmseal-*"); len(m) != 0 {
		t.Fatalf("pre-migration backup not deleted: %v", m)
	}
	if out := run(binNew, homeA, vault1, "", nil, "run", "-c", show); strings.Contains(out, "Migrated") || !strings.Contains(out, "got:one:two:") {
		t.Fatalf("second rc2 run (old pq key, migrated store):\n%s", out)
	}

	// 3. The rotation.
	run(binNew, homeA, vault1, "", nil, "machine", "upgrade", "--rotate-pq")
	miA2 := readHomeMachineInfo(t, homeA)
	if miA2.PQ == nil || miA2.PQ.Fingerprint == miA.PQ.Fingerprint {
		t.Fatalf("rotation did not change the pq key: %+v", miA2.PQ)
	}
	if out := run(binNew, homeA, vault1, "", nil, "run", "-c", show); !strings.Contains(out, "got:one:two:") {
		t.Fatalf("A after the rotation:\n%s", out)
	}
	run(binNew, homeB, vault1, "", nil, "push", "-k", "MIG_C=three")
	if out := run(binNew, homeA, vault1, "", nil, "run", "-c", show); !strings.Contains(out, "got:one:two:three") {
		t.Fatalf("A after B's push with the new key:\n%s", out)
	}
	if out := run(binNew, homeB, vault1, "", nil, "run", "-c", show); !strings.Contains(out, "got:one:two:three") {
		t.Fatalf("B after the rotation:\n%s", out)
	}

	// 4. vault2 was not updated: clear error, then a re-grant fixes it.
	out, err = exe(binNew, homeA, vault2, "", nil, "run", "-c", show)
	if err == nil || !strings.Contains(out, "machine "+miA.ID+" cannot open") || !strings.Contains(out, "pqvolt machine grant "+miA.ID+" -e default") ||
		!strings.Contains(out, "machine upgrade --republish-pq") {
		t.Fatalf("vault2 (old pq key) must fail with the re-grant hint: %v\n%s", err, out)
	}
	// Review 5: a vault listing a key this machine did NOT replace is refused.
	mfs, _ := filepath.Glob(filepath.Join(vault2, ".nvolt", "*", miA.ID+".json"))
	mfs2, _ := filepath.Glob(filepath.Join(vault2, ".nvolt", "*", "*", miA.ID+".json"))
	var mf string
	for _, f := range append(mfs, mfs2...) {
		if strings.Contains(f, "machines") {
			mf = f
		}
	}
	if mf == "" {
		t.Fatalf("machine file of %s not found in %s", miA.ID, vault2)
	}
	orig, err := os.ReadFile(mf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mf, []byte(strings.Replace(string(orig), miA.PQ.Fingerprint, "SHA256:someoneelseskey000000000000000000000000000=", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exe(binNew, homeA, vault2, "", nil, "machine", "upgrade", "--republish-pq"); err == nil || !strings.Contains(out, "not a key this machine replaced") {
		t.Fatalf("--republish-pq over a key this machine did not replace must be refused: %v\n%s", err, out)
	}
	if err := os.WriteFile(mf, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := run(binNew, homeA, vault2, "", nil, "machine", "upgrade", "--republish-pq"); !strings.Contains(out, "grant this environment again") {
		t.Fatalf("republish in vault2 must say the old wrap needs a re-grant:\n%s", out)
	}
	run(binNew, homeB, vault2, "y\n", nil, "machine", "grant", miA.ID, "-e", "default")
	if out := run(binNew, homeA, vault2, "", nil, "run", "-c", show); !strings.Contains(out, "got:v2::") {
		t.Fatalf("A in vault2 after the re-grant:\n%s", out)
	}

	// 5. An old copy of the home (pre-migration token store with the old seal
	// key and the old sealed seed) and the old PIN: the new wraps stay shut.
	if out, err := exe(binRC1, oldHome, vault1, "", nil, "run", "-c", show); err == nil && strings.Contains(out, "got:one:two:three") {
		t.Fatalf("an old store copy + old PIN opened the rotated vault:\n%s", out)
	}
	// ... and with the CURRENT sealed seed (published copy / new home files)
	// the old store has no key to unseal it.
	mixed := filepath.Join(tmp, "a-mixed")
	copyTree(t, homeA, mixed)
	_ = os.RemoveAll(filepath.Join(mixed, ".nvolt", "pkcs11"))
	copyTree(t, filepath.Join(oldHome, ".nvolt", "pkcs11"), filepath.Join(mixed, ".nvolt", "pkcs11"))
	if out, err := exe(binRC1, mixed, vault1, "", nil, "run", "-c", show); err == nil && strings.Contains(out, "got:one:two:three") {
		t.Fatalf("an old store copy + old PIN unsealed the NEW sealed seed:\n%s", out)
	}
}

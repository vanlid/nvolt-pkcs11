package cli

import (
	"bytes"
	"crypto/rsa"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

// testMachine is a vault machine whose private keys the test holds.
type testMachine struct {
	info *types.MachineInfo
	priv *rsa.PrivateKey
	pq   hybrid.PQKey // nil until givePQ
}

// addTestMachine registers a new RSA machine (no pq) in the vault's machines/.
func addTestMachine(t *testing.T, f *upgradeFixture, id string) *testMachine {
	t.Helper()
	priv, err := nvcrypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := nvcrypto.EncodePublicKeyPEM(&priv.PublicKey)
	fp, _ := nvcrypto.GenerateFingerprint(&priv.PublicKey)
	m := &types.MachineInfo{ID: id, PublicKey: string(pub), Fingerprint: fp, Hostname: id}
	if err := vault.AddMachineToVault(vault.GetVaultPaths(f.vaultPath, ""), m); err != nil {
		t.Fatal(err)
	}
	return &testMachine{info: m, priv: priv}
}

// givePQ publishes a fresh ML-KEM key as tm's pq block (what `machine
// upgrade` on that machine would do).
func givePQ(t *testing.T, f *upgradeFixture, tm *testMachine) {
	t.Helper()
	seed, err := hybrid.GenerateMLKEMSeed()
	if err != nil {
		t.Fatal(err)
	}
	k, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	pq := &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek), Fingerprint: hybrid.Fingerprint(ek), Sealer: "software"}
	if err := vault.PublishMachinePQ(vault.GetVaultPaths(f.vaultPath, ""), tm.info.ID, pq); err != nil {
		t.Fatal(err)
	}
	tm.info.PQ = pq
	tm.pq = k
}

func unwrapAs(t *testing.T, f *upgradeFixture, env string, tm *testMachine) []byte {
	t.Helper()
	mk, err := vault.CoreVault(f.paths).Unwrap(env, tm.info.ID, vault.ClassicalKeyFromDecrypter(tm.priv), tm.pq)
	if err != nil {
		t.Fatalf("unwrap %s as %s: %v", env, tm.info.ID, err)
	}
	return mk
}

func setPolicy(t *testing.T, f *upgradeFixture, scheme string) {
	t.Helper()
	if err := model.SavePolicy(filepath.Dir(vault.GetVaultPaths(f.vaultPath, "").Machines), model.Policy{MinScheme: scheme}); err != nil {
		t.Fatal(err)
	}
}

// withStdin feeds input to fmt.Scanln prompts while f runs.
func withStdin(t *testing.T, input string, f func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString(input); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	orig := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = orig; _ = r.Close() }()
	return captureStdout(f)
}

// Spec §7.4: push rewraps every machine with access; machines with a pq
// block get v2, machines without stay v1 (policy v1).
func TestPushWritesV2ForPQMachines(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	pqm := addTestMachine(t, f, "pqm-1")
	v1m := addTestMachine(t, f, "v1m-1")
	for _, tm := range []*testMachine{pqm, v1m} {
		if _, err := vault.GrantMachineAccess(f.paths, "prod", tm.info.ID, f.mk["prod"], f.self.ID); err != nil {
			t.Fatal(err)
		}
		if v := wrapVersionOf(t, f.paths.GetWrappedKeyPath("prod", tm.info.ID)); v != 0 {
			t.Fatalf("%s: setup wrap should be v1, got %d", tm.info.ID, v)
		}
	}
	givePQ(t, f, pqm) // upgraded after it was granted: holds a v1 wrap

	if out, err := captureStdout(func() error { return runPush("", "prod", "", []string{"NEW=1"}, false) }); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	for id, want := range map[string]int{f.self.ID: 2, pqm.info.ID: 2, v1m.info.ID: 0, f.other.ID: 0} {
		if got := wrapVersionOf(t, f.paths.GetWrappedKeyPath("prod", id)); got != want {
			t.Errorf("%s: wrap version %d, want %d", id, got, want)
		}
	}
	if !bytes.Equal(unwrapAs(t, f, "prod", pqm), f.mk["prod"]) {
		t.Fatal("pq machine's v2 wrap does not hold the master key")
	}
	if !bytes.Equal(unwrapAs(t, f, "prod", v1m), f.mk["prod"]) {
		t.Fatal("v1 machine's wrap does not hold the master key")
	}
	if _, err := os.Stat(filepath.Join(vault.GetVaultPaths(f.vaultPath, "").Machines, model.MarkerFileName)); err != nil {
		t.Fatalf("v2 wraps without the hybrid marker: %v", err)
	}
}

// Spec §7.4: under policy hybrid, granting a machine without pq is refused
// with a clear error (machine + `pqvolt machine upgrade`), before the prompt
// and without writing anything; a pq machine is granted v2.
func TestGrantRefusedUnderHybridPolicy(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	v1m := addTestMachine(t, f, "v1m-1")
	pqm := addTestMachine(t, f, "pqm-1")
	givePQ(t, f, pqm)
	setPolicy(t, f, "hybrid")

	before := snapshot(t, f.vaultPath)
	out, err := withStdin(t, "y\n", func() error { return runMachineGrant(v1m.info.ID, "prod", "") })
	if err == nil {
		t.Fatalf("grant of a pq-less machine under policy hybrid must fail\n%s", out)
	}
	for _, want := range []string{v1m.info.ID, "pqvolt machine upgrade"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if strings.Contains(out, "Are you sure") {
		t.Error("refusal must come before the confirmation prompt")
	}
	after := snapshot(t, f.vaultPath)
	if len(after) != len(before) {
		t.Fatalf("refused grant changed the vault file set: %d -> %d", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("refused grant changed %s", p)
		}
	}

	if out, err := withStdin(t, "y\n", func() error { return runMachineGrant(pqm.info.ID, "prod", "") }); err != nil {
		t.Fatalf("grant of a pq machine: %v\n%s", err, out)
	}
	if v := wrapVersionOf(t, f.paths.GetWrappedKeyPath("prod", pqm.info.ID)); v != 2 {
		t.Fatalf("granted wrap version %d, want 2", v)
	}
	if !bytes.Equal(unwrapAs(t, f, "prod", pqm), f.mk["prod"]) {
		t.Fatal("granted v2 wrap does not hold the master key")
	}
}

// sync --rotate re-encrypts secrets before wrapping: a wrap refusal must be
// found before any secret is touched, or the secrets end up under a key no
// wrap holds.
func TestSyncRotateRefusedUnderHybridPolicyChangesNothing(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	setPolicy(t, f, "hybrid") // f.other has access and no pq
	before := snapshot(t, f.vaultPath)
	out, err := captureStdout(func() error { return runSync(true, "prod", false) })
	if err == nil {
		t.Fatalf("sync --rotate must refuse\n%s", out)
	}
	if !strings.Contains(err.Error(), f.other.ID) || !strings.Contains(err.Error(), "pqvolt machine upgrade") {
		t.Errorf("error %q should name %s and `pqvolt machine upgrade`", err, f.other.ID)
	}
	after := snapshot(t, f.vaultPath)
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("refused sync --rotate changed %s", p)
		}
	}
}

// Spec §7.4: status shows v1/v2 per machine and env, and warns about v1
// wraps under policy hybrid.
func TestStatusShowsWrapVersions(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	statusProject, statusEnvironment = "", ""

	out, err := captureStdout(runStatus)
	if err != nil {
		t.Fatalf("status: %v\n%s", err, out)
	}
	selfLine, otherLine := lineWith(out, f.self.ID), lineWith(out, f.other.ID)
	if strings.Count(selfLine, "v2") != 2 || strings.Contains(selfLine, "v1") {
		t.Errorf("self should show v2 in both envs: %q\n%s", selfLine, out)
	}
	if strings.Count(otherLine, "v1") != 2 || strings.Contains(otherLine, "v2") {
		t.Errorf("other should show v1 in both envs: %q\n%s", otherLine, out)
	}
	if strings.Contains(out, "wraps remain") {
		t.Errorf("no warning expected under policy v1:\n%s", out)
	}

	setPolicy(t, f, "hybrid")
	if out, err = captureStdout(runStatus); err != nil {
		t.Fatalf("status: %v\n%s", err, out)
	}
	if !strings.Contains(out, "2 v1 wraps remain (policy hybrid)") {
		t.Errorf("missing v1 warning:\n%s", out)
	}
}

// lineWith returns the first line of s that contains the machine id and a
// wrap version (a machine access row), with the id itself removed so that an
// id containing "v1" or "v2" cannot skew the counts.
func lineWith(s, id string) string {
	for _, l := range strings.Split(s, "\n") {
		if !strings.Contains(l, id) {
			continue
		}
		rest := strings.ReplaceAll(l, id, "")
		if strings.Contains(rest, "v1") || strings.Contains(rest, "v2") {
			return rest
		}
	}
	return ""
}

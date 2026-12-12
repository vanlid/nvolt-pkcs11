package cli

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

func policyDir(f *upgradeFixture) string {
	return filepath.Dir(vault.GetVaultPaths(f.vaultPath, "").Machines)
}

func loadPolicy(t *testing.T, f *upgradeFixture) string {
	t.Helper()
	p, err := model.LoadPolicy(policyDir(f))
	if err != nil {
		t.Fatal(err)
	}
	return p.MinScheme
}

func TestPolicySetRefusesWhenV1MachinesHaveAccess(t *testing.T) {
	f := newLocalUpgradeFixture(t)             // self + other, both v1 with access to default + prod
	noAccess := addTestMachine(t, f, "idle-1") // registered, no wraps: does not block

	out, err := captureStdout(func() error { return runVaultPolicy("", false, false, false) })
	if err != nil || !strings.Contains(out, "min_scheme: v1") {
		t.Fatalf("print policy: %v\n%s", err, out)
	}

	out, err = captureStdout(func() error { return runVaultPolicy("hybrid", true, false, false) })
	if err == nil {
		t.Fatalf("hybrid must be refused while pq-less machines have access\n%s", out)
	}
	for _, want := range []string{f.self.ID, f.other.ID, "pqvolt machine upgrade"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q lacks %q", err, want)
		}
	}
	if strings.Contains(err.Error(), noAccess.info.ID) {
		t.Errorf("machine without access listed: %q", err)
	}
	if _, serr := os.Stat(filepath.Join(policyDir(f), model.PolicyFileName)); serr == nil {
		t.Fatal("refused policy change wrote policy.json")
	}
	if _, serr := os.Stat(filepath.Join(vault.GetVaultPaths(f.vaultPath, "").Machines, model.MarkerFileName)); serr == nil {
		t.Fatal("refused policy change wrote the hybrid marker")
	}

	// Upgrade self; other still blocks.
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	_, err = captureStdout(func() error { return runVaultPolicy("hybrid", true, false, false) })
	if err == nil || !strings.Contains(err.Error(), f.other.ID) || strings.Contains(err.Error(), f.self.ID) {
		t.Fatalf("want refusal naming only %s, got %v", f.other.ID, err)
	}

	// other gets a pq block (its own `machine upgrade`): hybrid is accepted
	// although other's wraps are still v1 (rewrapped on the next push/sync).
	other := &testMachine{info: f.other}
	givePQ(t, f, other)
	if out, err := captureStdout(func() error { return runVaultPolicy("hybrid", true, false, false) }); err != nil {
		t.Fatalf("set hybrid: %v\n%s", err, out)
	}
	if got := loadPolicy(t, f); got != "hybrid" {
		t.Fatalf("policy %q, want hybrid", got)
	}
	if _, err := os.Stat(filepath.Join(vault.GetVaultPaths(f.vaultPath, "").Machines, model.MarkerFileName)); err != nil {
		t.Fatalf("hybrid policy without the marker: %v", err)
	}
	out, err = captureStdout(func() error { return runVaultPolicy("", false, false, false) })
	if err != nil || !strings.Contains(out, "min_scheme: hybrid") {
		t.Fatalf("print policy: %v\n%s", err, out)
	}

	if _, err := captureStdout(func() error { return runVaultPolicy("bogus", true, false, false) }); err == nil {
		t.Fatal("unknown scheme must be refused")
	}
	if out, err := captureStdout(func() error { return runVaultPolicy("v1", true, false, false) }); err != nil {
		t.Fatalf("set v1: %v\n%s", err, out)
	}
	if got := loadPolicy(t, f); got != "v1" {
		t.Fatalf("policy %q, want v1", got)
	}
}

// Org vault: policy.json at the repo root is committed and pushed.
func TestPolicySetOrgVaultPushes(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	if out, err := upgrade(t, "software", false); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, out)
	}
	givePQ(t, f, &testMachine{info: f.other})
	gitRun(t, f.vaultPath, "add", "-A")
	gitRun(t, f.vaultPath, "commit", "-m", "other upgraded")
	gitRun(t, f.vaultPath, "push", "origin", "HEAD")

	if out, err := captureStdout(func() error { return runVaultPolicy("hybrid", true, false, false) }); err != nil {
		t.Fatalf("set hybrid: %v\n%s", err, out)
	}
	if st := gitRun(t, f.vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("vault not clean after policy change:\n%s", st)
	}
	if !strings.Contains(gitRun(t, bare, "show", "HEAD:"+model.PolicyFileName), `"hybrid"`) {
		t.Fatal("pushed policy.json is not hybrid")
	}
}

// A rejected push leaves the org vault as it was: no policy.json, no
// marker, no local commit.
func TestPolicySetPushRejectedRollsBack(t *testing.T) {
	f, bare := newOrgUpgradeFixture(t)
	for _, m := range []*testMachine{{info: f.self}, {info: f.other}} {
		givePQ(t, f, m) // pq blocks without the marker: marker comes from the policy
	}
	if err := os.Remove(filepath.Join(vault.GetVaultPaths(f.vaultPath, "").Machines, model.MarkerFileName)); err != nil {
		t.Fatal(err)
	}
	gitRun(t, f.vaultPath, "add", "-A")
	gitRun(t, f.vaultPath, "commit", "-m", "pq blocks")
	gitRun(t, f.vaultPath, "push", "origin", "HEAD")
	head := gitRun(t, f.vaultPath, "rev-parse", "HEAD")

	hook := filepath.Join(bare, "hooks", "pre-receive")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := captureStdout(func() error { return runVaultPolicy("hybrid", true, false, false) }); err == nil {
		t.Fatal("want an error when the push is rejected")
	}
	if got := gitRun(t, f.vaultPath, "rev-parse", "HEAD"); got != head {
		t.Fatalf("local commit not rolled back: HEAD %s, want %s", got, head)
	}
	if st := gitRun(t, f.vaultPath, "status", "--porcelain"); st != "" {
		t.Fatalf("work tree not restored:\n%s", st)
	}
	if got := loadPolicy(t, f); got != "v1" {
		t.Fatalf("policy %q after rollback, want v1", got)
	}
}

// A classical-only EC machine (no pq block, classical-v1 wrap) with access
// blocks `vault policy --min-scheme hybrid` like a pq-less RSA machine.
func TestPolicySetRefusesClassicalOnlyECMachine(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	paths := vault.GetVaultPaths(f.vaultPath, "")
	priv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(priv.PublicKey())
	m := &types.MachineInfo{ID: "tpm-ec-1", Hostname: "pc", KeyType: "p384",
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		Fingerprint: hybrid.Fingerprint(der)}
	cv := vault.CoreVault(paths)
	if err := cv.AddMachine(m); err != nil {
		t.Fatal(err)
	}
	mk := make([]byte, 32)
	rand.Read(mk)
	if err := cv.WrapFor(m, "default", mk, f.self.ID); err != nil {
		t.Fatal(err)
	}
	_, err = captureStdout(func() error { return runVaultPolicy("hybrid", true, false, false) })
	if err == nil || !strings.Contains(err.Error(), "tpm-ec-1 (access: default)") {
		t.Fatalf("want refusal naming the classical EC machine, got %v", err)
	}
}

// rc2 item 25 F: status shows a classical-v1 wrap as "classical" (it showed
// "v2") and counts it under policy hybrid.
func TestStatusShowsClassicalWrap(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	paths := vault.GetVaultPaths(f.vaultPath, "")
	priv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(priv.PublicKey())
	m := &types.MachineInfo{ID: "ec-cl-1", Hostname: "pc", KeyType: "p384",
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		Fingerprint: hybrid.Fingerprint(der)}
	cv := vault.CoreVault(paths)
	if err := cv.AddMachine(m); err != nil {
		t.Fatal(err)
	}
	if err := cv.WrapFor(m, "default", f.mk["default"], f.self.ID); err != nil {
		t.Fatal(err)
	}
	statusProject, statusEnvironment = "", ""
	out, err := captureStdout(runStatus)
	if err != nil {
		t.Fatalf("status: %v\n%s", err, out)
	}
	line := ""
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "ec-cl-1") && strings.Contains(l, " - ") || strings.Contains(l, "ec-cl-1") && strings.Contains(l, "classical") {
			line = strings.ReplaceAll(l, "ec-cl-1", "")
			break
		}
	}
	if !strings.Contains(line, "classical") || strings.Contains(line, "v2") {
		t.Fatalf("classical wrap cell: %q\n%s", line, out)
	}
	setPolicy(t, f, "hybrid")
	if out, err = captureStdout(runStatus); err != nil {
		t.Fatalf("status: %v\n%s", err, out)
	}
	if !strings.Contains(out, "1 classical-v1 wraps remain (policy hybrid)") {
		t.Fatalf("missing classical warning:\n%s", out)
	}
}

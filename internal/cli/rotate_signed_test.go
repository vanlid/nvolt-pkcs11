package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

func TestRotateSignedHandover(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
		f.memberOther("prod")
		f.as(f.other)
		if out, err := f.pullOut("prod"); err != nil {
			t.Fatalf("other pull: %v\n%s", err, out)
		}
		f.as(f.laptop)
		if out, err := rotate(t, "", "prod", false); err != nil {
			t.Fatalf("rotate: %v\n%s", err, out)
		}
		f.gitPull()
		var ki map[string]any
		readJSON(t, f.abs(f.plp("keyinfo/prod.json")), &ki)
		if ki["prev_env_sig"] == nil || ki["prev"] == nil {
			t.Fatalf("keyinfo without handover: %v", ki)
		}
		f.assertClean()
		f.as(f.other)
		out, err := f.pullOut("prod")
		if err != nil || !strings.Contains(out, "API_KEY='s3cret'") {
			t.Fatalf("other pull after rotate: %v\n%s", err, out)
		}
		if chain := f.trustStore().Envs[f.plp("prod")]; len(chain) != 2 {
			t.Fatalf("other's trust chain %v, want two keys", chain)
		}
	})
}

func TestRotateSignedAllEnvs(t *testing.T) {
	f := newSignedFixture(t, true)
	f.seedEnv("prod", map[string]string{"A": "1"})
	f.seedEnv("staging", map[string]string{"B": "2"})
	if out, err := rotate(t, "", "", true); err != nil {
		t.Fatalf("rotate --all-envs: %v\n%s", err, out)
	}
	for _, env := range []string{"prod", "staging"} {
		var ki map[string]any
		readJSON(t, f.abs(f.plp("keyinfo/"+env+".json")), &ki)
		if ki["prev"] == nil {
			t.Fatalf("%s not rotated", env)
		}
	}
	if n := gitRun(t, f.bare, "log", "-1", "--format=%s"); !strings.Contains(n, "prod, staging") {
		t.Fatalf("one commit for both: %q", n)
	}
	f.assertClean()
}

func TestRotateRefusesSwappedHolder(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"A": "1"})
	f.memberOther("prod")
	priv, _ := nvcrypto.GenerateRSAKeypair()
	pub, _ := nvcrypto.EncodePublicKeyPEM(&priv.PublicKey)
	p := f.abs("machines/" + f.other.mi.ID + ".json")
	var m map[string]any
	readJSON(t, p, &m)
	m["public_key"] = string(pub)
	writeJSONFile(t, p, m)
	before := snapshot(t, f.root())
	if out, err := rotate(t, "", "prod", false); err == nil {
		t.Fatalf("rotate wrapped for a swapped key:\n%s", out)
	}
	assertUnchanged(t, "refused rotation", before, snapshot(t, f.root()))
}

// Two clones rotate prod from the same key: the machine that already saw
// one rotation refuses the other (a fork of the environment key).
func TestOtherMachineRefusesForkedRotation(t *testing.T) {
	f := newSignedFixture(t, false)
	mk := f.seedEnv("prod", map[string]string{"A": "1"})
	f.memberOther("prod")
	before := snapshot(t, f.root())
	if out, err := rotate(t, "", "prod", false); err != nil { // laptop: K1 -> K2, learnt
		t.Fatalf("rotate: %v\n%s", err, out)
	}
	// the other clone, still at K1, rotates K1 -> K3; its files win the merge
	for p := range snapshot(t, f.root()) {
		if _, ok := before[p]; !ok {
			_ = os.Remove(p)
		}
	}
	for p, b := range before {
		_ = os.WriteFile(p, []byte(b), 0o644)
	}
	f.as(f.other)
	f.rotateCore("prod", mk)
	f.as(f.laptop)
	_, err := f.pullOut("prod")
	if !errors.Is(err, vaultops.ErrEnvFork) {
		t.Fatalf("want ErrEnvFork, got %v", err)
	}
}

func TestRotateUnsignedUnchanged(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := rotate(t, "", "prod", false); err != nil {
		t.Fatalf("rotate: %v\n%s", err, out)
	}
	if vault.FileExists(filepath.Join(filepath.Dir(f.paths.Secrets), "keyinfo")) {
		t.Fatal("unsigned rotation wrote keyinfo/")
	}
	hp, _ := vault.GetHomePaths()
	if _, err := os.Stat(filepath.Join(hp.Root, "trust")); !os.IsNotExist(err) {
		t.Fatal("trust store written for an unsigned vault")
	}
}

func TestSyncRotateSigned(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.seedEnv("prod", map[string]string{"A": "1"})
		f.memberOther("prod")
		if out, err := captureStdout(func() error { return runSync(true, "prod", false) }); err != nil {
			t.Fatalf("sync --rotate: %v\n%s", err, out)
		}
		var ki map[string]any
		readJSON(t, f.abs(f.plp("keyinfo/prod.json")), &ki)
		if ki["prev"] == nil {
			t.Fatal("not rotated")
		}
		f.assertClean()
		if org {
			if st := gitRun(t, f.vaultPath(), "status", "--porcelain"); st != "" {
				t.Fatalf("not committed:\n%s", st)
			}
		}
		f.as(f.other)
		if out, err := f.pullOut("prod"); err != nil || !strings.Contains(out, "A='1'") {
			t.Fatalf("other pull: %v\n%s", err, out)
		}
	})
}

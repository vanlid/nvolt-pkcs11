package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// countUnseals counts the pq keys a command loads AND uses (each one
// unseals the sealed seed once on its first decapsulation).
func countUnseals(t *testing.T) *int {
	t.Helper()
	n := new(int)
	old := loadPQKey
	loadPQKey = func() (hybrid.PQKey, error) {
		k, err := old()
		if err != nil || k == nil {
			return k, err
		}
		return &countingPQ{inner: k, n: n}, nil
	}
	t.Cleanup(func() { loadPQKey = old })
	return n
}

type countingPQ struct {
	inner hybrid.PQKey
	once  sync.Once
	n     *int
}

func (c *countingPQ) Decapsulate(ct []byte) ([]byte, error) {
	c.once.Do(func() { *c.n++ })
	return c.inner.Decapsulate(ct)
}

func (f *signedFixture) push(env string, kv ...string) (string, error) {
	f.t.Helper()
	return captureStdout(func() error { return runPush("", env, "", kv, false) })
}

func TestPushSignedSecretVerifies(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
		if out, err := f.push("prod", "NEW=1"); err != nil {
			t.Fatalf("push: %v\n%s", err, out)
		}
		var head map[string]json.RawMessage
		readJSON(t, f.abs(f.plp("secrets/prod/NEW.enc.json")), &head)
		if string(head["version"]) != "3" || head["sig"] == nil || head["env_sig"] == nil {
			t.Fatalf("secret file: %v", head)
		}
		f.assertClean()
		out, err := f.pullOut("prod")
		if err != nil || !strings.Contains(out, "NEW='1'") || !strings.Contains(out, "API_KEY='s3cret'") {
			t.Fatalf("pull: %v\n%s", err, out)
		}
		if org {
			if st := gitRun(t, f.vaultPath(), "status", "--porcelain"); st != "" {
				t.Fatalf("not committed:\n%s", st)
			}
		}
	})
}

func TestPushSignedNewEnv(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		if out, err := f.push("staging", "S=1"); err != nil {
			t.Fatalf("push: %v\n%s", err, out)
		}
		if !vault.FileExists(f.abs(f.plp("keyinfo/staging.json"))) {
			t.Fatal("no keyinfo/staging.json")
		}
		ents, _ := os.ReadDir(f.abs(f.plp("wrapped_keys/staging")))
		if len(ents) != 1 || ents[0].Name() != f.laptop.mi.ID+".json" {
			t.Fatalf("wraps: %v", ents)
		}
		f.assertClean()
		out, err := f.pullOut("staging")
		if err != nil || !strings.Contains(out, "S='1'") {
			t.Fatalf("pull: %v\n%s", err, out)
		}
	})
}

func TestPushSignedRecreatedEnvRefused(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	if out, err := f.pullOut("prod"); err != nil { // the trust store learns prod
		t.Fatalf("pull: %v\n%s", err, out)
	}
	_ = os.Remove(f.abs("keyinfo/prod.json"))
	_ = os.RemoveAll(f.abs("wrapped_keys/prod"))
	before := snapshot(t, f.root())
	_, err := f.push("prod", "X=1")
	if !errors.Is(err, vaultops.ErrEnvFork) {
		t.Fatalf("want ErrEnvFork, got %v", err)
	}
	assertUnchanged(t, "refused push", before, snapshot(t, f.root()))
}

func TestPushSignedOneUnseal(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	n := countUnseals(t)
	if out, err := f.push("prod", "A=1", "B=2", "C=3"); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	if *n != 1 {
		t.Fatalf("push unsealed %d times, want 1", *n)
	}
}

func TestPushUnsignedUnchanged(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	if out, err := captureStdout(func() error { return runPush("", "prod", "", []string{"NEW=1"}, false) }); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	var head map[string]json.RawMessage
	readJSON(t, filepath.Join(f.paths.GetSecretsPath("prod"), "NEW.enc.json"), &head)
	if string(head["version"]) != "2" || head["sig"] != nil || head["key_id"] != nil {
		t.Fatalf("unsigned secret changed format: %v", head)
	}
	hp, _ := vault.GetHomePaths()
	if _, err := os.Stat(filepath.Join(hp.Root, "trust")); !os.IsNotExist(err) {
		t.Fatal("trust store written for an unsigned vault")
	}
}

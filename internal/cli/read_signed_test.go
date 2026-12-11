package cli

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

func TestPullSignedVerifies(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.seedEnv("prod", map[string]string{"API_KEY": "s3cret", "DB": "pg://x"})
		out, err := f.pullOut("prod")
		if err != nil {
			t.Fatalf("pull: %v\n%s", err, out)
		}
		if !strings.Contains(out, "API_KEY='s3cret'\n") || !strings.Contains(out, "DB='pg://x'\n") {
			t.Fatalf("pull output:\n%s", out)
		}
		// the trust store learnt the environment's key
		if !f.trustStore().KnowsEnv(f.plp("prod")) {
			t.Fatal("trust store did not learn the environment")
		}
	})
}

func TestPullRefusesForgedSecret(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		mk := f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
		// someone with git write access who also knows the master key, but
		// holds no member signing key
		forged, err := vaultops.SealSecretV3(mk, f.project, "prod", "API_KEY", "evil")
		if err != nil {
			t.Fatal(err)
		}
		lp := f.plp("secrets/prod/API_KEY.enc.json")
		if err := os.WriteFile(f.abs(lp), forged, 0o644); err != nil {
			t.Fatal(err)
		}
		f.gitCommitPush("forge")
		out, err := f.pullOut("prod")
		if err == nil || !strings.Contains(err.Error(), lp) || !errors.Is(err, vaultops.ErrUnverified) {
			t.Fatalf("want a refusal naming %s, got %v\n%s", lp, err, out)
		}
		if strings.Contains(out, "evil") {
			t.Fatal("forged value printed")
		}
	})
}

func TestPullStaleSecretMessage(t *testing.T) {
	f := newSignedFixture(t, false)
	mk := f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	lp := "secrets/prod/API_KEY.enc.json"
	old, _ := os.ReadFile(f.abs(lp))
	f.rotateCore("prod", mk)
	// a branch that added the secret before the rotation merges afterwards
	if err := os.WriteFile(f.abs(lp), old, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := f.pullOut("prod")
	if !errors.Is(err, vaultops.ErrStaleKey) || !strings.Contains(err.Error(), "pqvolt vault verify --fix") {
		t.Fatalf("want the stale-key text, got %v", err)
	}
}

func TestRunSignedInjectsEnv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	outFile := filepath.Join(t.TempDir(), "out")
	_, err := captureStdout(func() error {
		return runWithSecrets("prod", nil, []string{"sh", "-c", `printf %s "$API_KEY" > "$0"`, outFile})
	})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(outFile); string(b) != "s3cret" {
		t.Fatalf("child saw %q", b)
	}
}

func TestVaultShowSigned(t *testing.T) {
	f := newSignedFixture(t, true)
	out, err := captureStdout(runVaultShow)
	if err != nil {
		t.Fatalf("vault show: %v\n%s", err, out)
	}
	if want := "Vault: signed, ID " + sign.ShortVaultID(f.vaultID) + " (" + f.vaultID + ")"; !strings.Contains(out, want) {
		t.Fatalf("output lacks %q:\n%s", want, out)
	}
	if !strings.Contains(out, "member") {
		t.Fatalf("no member status:\n%s", out)
	}
}

func TestPullUnsignedUnchanged(t *testing.T) {
	newLocalUpgradeFixture(t)
	out, err := captureStdout(func() error { return runPull("prod", nil, false) })
	if err != nil || !strings.Contains(out, "FOO='bar-prod'") {
		t.Fatalf("pull: %v\n%s", err, out)
	}
	hp, _ := vault.GetHomePaths()
	if _, err := os.Stat(filepath.Join(hp.Root, "trust")); !os.IsNotExist(err) {
		t.Fatal("trust store written for an unsigned vault")
	}
	out, err = captureStdout(runVaultShow)
	if err != nil || !strings.Contains(out, "Vault: unsigned") {
		t.Fatalf("vault show: %v\n%s", err, out)
	}
}

// pull -p a -p b of one signed org vault: both projects verified, and what
// both reads learnt is saved (one trust store).
func TestPullSignedComposesProjects(t *testing.T) {
	f := newSignedFixture(t, true)
	f.seedEnv("prod", map[string]string{"A": "1"})
	if out, err := captureStdout(func() error { return runPush("", "prod", "web", []string{"W=2"}, false) }); err != nil {
		t.Fatalf("push web: %v\n%s", err, out)
	}
	_ = os.Remove(f.trustFile())
	f.pin()
	out, err := captureStdout(func() error { return runPull("prod", []string{"app", "web"}, false) })
	if err != nil || !strings.Contains(out, "A='1'") || !strings.Contains(out, "W='2'") {
		t.Fatalf("pull: %v\n%s", err, out)
	}
	tr := f.trustStore()
	if !tr.KnowsEnv("app/prod") || !tr.KnowsEnv("web/prod") {
		t.Fatalf("trust store envs: %v", tr.Envs)
	}
}

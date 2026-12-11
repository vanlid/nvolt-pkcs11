package cli

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// gitProject makes the fixture's project dir a git repository and commits
// everything (a project vault in the user's own repo).
func (f *signedFixture) gitProject(msg string) {
	f.t.Helper()
	if f.org {
		f.t.Fatal("gitProject: project vaults only")
	}
	if _, err := os.Stat(f.projDir + "/.git"); err != nil {
		gitRun(f.t, f.projDir, "init", "-q")
	}
	f.gitCommitProject(msg)
}

func (f *signedFixture) gitCommitProject(msg string) {
	f.t.Helper()
	gitRun(f.t, f.projDir, "add", "-A")
	gitRun(f.t, f.projDir, "commit", "-q", "-m", msg)
}

func verifyOut(t *testing.T, fix, yes bool) (string, error) {
	t.Helper()
	return captureStdout(func() error { return runVaultVerify(fix, yes) })
}

func TestVerifySignedReportsAll(t *testing.T) {
	f := newSignedFixture(t, false)
	mk := f.seedEnv("prod", map[string]string{"A": "1", "B": "2"})
	oldB, _ := os.ReadFile(f.abs("secrets/prod/B.enc.json"))
	nk := f.rotateCore("prod", mk)
	if err := os.WriteFile(f.abs("secrets/prod/B.enc.json"), oldB, 0o644); err != nil { // stale
		t.Fatal(err)
	}
	forged, _ := vaultops.SealSecretV3(nk, "", "prod", "A", "evil") // not signed
	if err := os.WriteFile(f.abs("secrets/prod/A.enc.json"), forged, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.abs("machines/rogue-abcdefg.json"), []byte(`{"id":"rogue-abcdefg","public_key":"x"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := verifyOut(t, false, false)
	if err == nil {
		t.Fatalf("verify must fail:\n%s", out)
	}
	for _, want := range []string{"secrets/prod/A.enc.json: ", "machines/rogue-abcdefg.json: ", "secrets/prod/B.enc.json: ", "Can be repaired by: " + f.laptop.mi.ID} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestVerifyFixRepairsMergedSecret(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	f.gitProject("base")
	gitRun(t, f.projDir, "checkout", "-q", "-b", "feature")
	if out, err := f.push("prod", "NEW=1"); err != nil {
		t.Fatalf("push on feature: %v\n%s", err, out)
	}
	f.gitCommitProject("add NEW")
	gitRun(t, f.projDir, "checkout", "-q", "main")
	if out, err := rotate(t, "", "prod", false); err != nil {
		t.Fatalf("rotate on main: %v\n%s", err, out)
	}
	f.gitCommitProject("rotate")
	gitRun(t, f.projDir, "merge", "-q", "--no-edit", "feature")
	if _, err := f.pullOut("prod"); !errors.Is(err, vaultops.ErrStaleKey) {
		t.Fatalf("pull after the merge: want ErrStaleKey, got %v", err)
	}
	out, err := verifyOut(t, true, true)
	if err != nil {
		t.Fatalf("verify --fix: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Repaired 1 secret(s)") || strings.Contains(out, "Warning: NEW") {
		t.Fatalf("output:\n%s", out)
	}
	out, err = f.pullOut("prod")
	if err != nil || !strings.Contains(out, "NEW='1'") || !strings.Contains(out, "API_KEY='s3cret'") {
		t.Fatalf("pull after the repair: %v\n%s", err, out)
	}
	f.assertClean()
}

func TestVerifyFixWarnsAfterRevocation(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	f.memberOther("prod")
	f.gitProject("base")
	gitRun(t, f.projDir, "checkout", "-q", "-b", "feature")
	if out, err := f.push("prod", "NEW=1"); err != nil {
		t.Fatalf("push on feature: %v\n%s", err, out)
	}
	f.gitCommitProject("add NEW")
	gitRun(t, f.projDir, "checkout", "-q", "main")
	if out, err := f.rm(false, f.other.mi.ID); err != nil { // removal + rotation
		t.Fatalf("rm: %v\n%s", err, out)
	}
	f.gitCommitProject("remove other")
	gitRun(t, f.projDir, "merge", "-q", "--no-edit", "feature")
	out, err := verifyOut(t, true, true)
	if err != nil {
		t.Fatalf("verify --fix: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Warning: NEW was readable by a machine removed before the rotation; consider changing its value.") {
		t.Fatalf("no revocation warning:\n%s", out)
	}
}

func TestVerifyFixRejectsForgedHistory(t *testing.T) {
	f := newSignedFixture(t, false)
	mk := f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	wp := f.abs("wrapped_keys/prod/" + f.laptop.mi.ID + ".json")
	genuine, _ := os.ReadFile(wp)
	var w map[string]any
	readJSON(t, wp, &w)
	es := w["env_sig"].(map[string]any)
	ed := es["ed25519"].(string)
	es["ed25519"] = map[bool]string{true: "B", false: "A"}[ed[0] == 'A'] + ed[1:]
	writeJSONFile(t, wp, w)
	f.gitProject("base with a forged own wrap")
	if err := os.WriteFile(wp, genuine, 0o644); err != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(f.abs("secrets/prod/API_KEY.enc.json"))
	f.rotateCore("prod", mk)
	f.gitCommitProject("rotate")
	if err := os.WriteFile(f.abs("secrets/prod/API_KEY.enc.json"), old, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := verifyOut(t, true, true)
	if err == nil {
		t.Fatalf("a forged wrap in history must not repair:\n%s", out)
	}
	if !strings.Contains(out, "skipped 1 version(s)") || !strings.Contains(out, "cannot repair API_KEY") {
		t.Fatalf("output:\n%s", out)
	}
	if b, _ := os.ReadFile(f.abs("secrets/prod/API_KEY.enc.json")); string(b) != string(old) {
		t.Fatal("secret changed")
	}
}

func TestVerifyFixOtherHolderMessage(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"A": "1"})
	f.memberOther("prod")
	f.gitProject("base")
	f.as(f.other)
	if out, err := f.push("staging", "S=1"); err != nil {
		t.Fatalf("other push: %v\n%s", err, out)
	}
	f.gitCommitProject("staging")
	old, _ := os.ReadFile(f.abs("secrets/staging/S.enc.json"))
	if out, err := rotate(t, "", "staging", false); err != nil {
		t.Fatalf("other rotate: %v\n%s", err, out)
	}
	f.gitCommitProject("rotate staging")
	if out, err := f.grant("", f.laptop.mi.ID, "staging", true, false); err != nil {
		t.Fatalf("other grants laptop: %v\n%s", err, out)
	}
	f.gitCommitProject("grant laptop")
	if err := os.WriteFile(f.abs("secrets/staging/S.enc.json"), old, 0o644); err != nil {
		t.Fatal(err)
	}
	f.as(f.laptop)
	out, err := verifyOut(t, true, true)
	if err == nil {
		t.Fatalf("laptop never held the old key:\n%s", out)
	}
	if !strings.Contains(out, "cannot repair S: this machine never held key ") || !strings.Contains(out, "machines that did: "+f.other.mi.ID) {
		t.Fatalf("output:\n%s", out)
	}
}

func TestVerifyUnsignedUnchanged(t *testing.T) {
	newLocalUpgradeFixture(t)
	out, err := verifyOut(t, false, false)
	if err != nil || strings.Contains(out, "Signed") {
		t.Fatalf("unsigned verify: %v\n%s", err, out)
	}
	if _, err := verifyOut(t, true, true); err == nil {
		t.Fatal("--fix on an unsigned vault must be refused")
	}
}

// The core alone cannot order a removal and a rotation (it warns whenever
// a removal lists the environment); git history can: a machine removed
// AFTER the rotation never held the new key, and could not read a secret
// added under the old key any more than before, so no warning.
func TestVerifyFixNoWarningForLaterRemoval(t *testing.T) {
	f := newSignedFixture(t, false)
	mk := f.seedEnv("prod", map[string]string{"API_KEY": "s3cret"})
	f.memberOther("prod")
	f.gitProject("base")
	gitRun(t, f.projDir, "checkout", "-q", "-b", "feature")
	if out, err := f.push("prod", "NEW=1"); err != nil {
		t.Fatalf("push on feature: %v\n%s", err, out)
	}
	f.gitCommitProject("add NEW")
	gitRun(t, f.projDir, "checkout", "-q", "main")
	if out, err := rotate(t, "", "prod", false); err != nil {
		t.Fatalf("rotate: %v\n%s", err, out)
	}
	f.gitCommitProject("rotate")
	if out, err := f.rm(true, f.other.mi.ID); err != nil { // removal after the rotation
		t.Fatalf("rm --no-rotate: %v\n%s", err, out)
	}
	f.gitCommitProject("remove other later")
	gitRun(t, f.projDir, "merge", "-q", "--no-edit", "feature")
	s := f.open()
	ss, err := s.StaleSecrets("prod")
	if err != nil || len(ss) != 1 {
		t.Fatalf("stale: %+v %v", ss, err)
	}
	if est, _ := s.RotatedAfterRemoval("prod", ss[0].KeyID); !est {
		t.Fatal("test premise: the core estimate should warn")
	}
	_ = mk
	out, err := verifyOut(t, true, true)
	if err != nil {
		t.Fatalf("verify --fix: %v\n%s", err, out)
	}
	if strings.Contains(out, "Warning: NEW") {
		t.Fatalf("warned although the removal came after the rotation:\n%s", out)
	}
}

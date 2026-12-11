package cli

import (
	"bytes"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// sharedIdentity is rc2 finding 7: two computers (homes A and B) with one
// machine identity (the same security key: same classical key, same machine
// ID, same FIDO2 authenticator), an org vault cloned from a local bare repo.
// B rotates the pq key; A still has the old one.
type sharedIdentity struct {
	f            *upgradeFixture
	bare         string
	homeA, homeB string
	auth         *fakeAuthenticator
	oldFP, newFP string
}

func newSharedIdentity(t *testing.T) *sharedIdentity {
	t.Helper()
	s := &sharedIdentity{auth: newFakeAuthenticator()}
	useAuthenticator(t, s.auth)
	s.f, s.bare = newOrgUpgradeFixture(t)
	if out, err := upgrade(t, "fido2", false); err != nil {
		t.Fatalf("upgrade fido2 on A: %v\n%s", err, out)
	}
	s.homeA, _ = os.UserHomeDir()
	mi, _ := vault.LoadMachineInfo()
	s.oldFP = mi.PQ.Fingerprint
	if mi.PQ.SealedSeed == nil {
		t.Fatal("fixture: A's machine-info has no published sealed seed")
	}

	// Computer B: the same ~/.nvolt (identity, org vault clone).
	s.homeB = t.TempDir()
	if out, err := exec.Command("cp", "-a", filepath.Join(s.homeA, ".nvolt"), filepath.Join(s.homeB, ".nvolt")).CombinedOutput(); err != nil {
		t.Fatalf("copy home: %v\n%s", err, out)
	}
	testhome.Set(t, s.homeB)
	miB, err := vault.LoadMachineInfo()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := captureStdout(func() error { return rotatePQKey(miB) }); err != nil {
		t.Fatalf("rotate on B: %v\n%s", err, out)
	}
	miB, _ = vault.LoadMachineInfo()
	s.newFP = miB.PQ.Fingerprint
	if s.newFP == s.oldFP || !miB.PQ.ReplacesKey(s.oldFP) {
		t.Fatalf("fixture: B's rotation: %+v", miB.PQ)
	}
	if !strings.Contains(gitRun(t, s.bare, "show", "HEAD:machines/"+mi.ID+".json"), s.newFP) {
		t.Fatal("fixture: B's new key not pushed")
	}
	testhome.Set(t, s.homeA)
	return s
}

// stateA is A's local pq state: machine-info.json and the sealed seed.
func stateA(t *testing.T, id string) (mi, sealed []byte) {
	t.Helper()
	hp, _ := vault.GetHomePaths()
	mi, _ = os.ReadFile(hp.MachineInfo)
	sp, _ := keyprovider.SealedPath(id)
	sealed, _ = os.ReadFile(sp)
	return mi, sealed
}

func vaultPQ(t *testing.T, s *sharedIdentity) *types.PQInfo {
	t.Helper()
	return vaultMachine(t, s.f, s.f.self.ID).PQ
}

// TestSharedIdentityRotationAdoptedOnPull: A deletes its sealed seed and
// pulls (finding 7 as reported). The old seed is not restored from
// machine-info.json (c); the vault's newer key is verified with A's own
// authenticator and taken over (a); the pull succeeds.
func TestSharedIdentityRotationAdoptedOnPull(t *testing.T) {
	s := newSharedIdentity(t)
	id := s.f.self.ID
	sp, _ := keyprovider.SealedPath(id)
	if err := os.Remove(sp); err != nil {
		t.Fatal(err)
	}

	// (c) regression: with the vault on B's key, the old seed must not come
	// back from machine-info.json's published copy.
	gitRun(t, s.f.vaultPath, "pull", "--ff-only")
	mi, _ := vault.LoadMachineInfo()
	if _, err := keyprovider.UnsealSeed(id, mi.KeySource); err == nil || !strings.Contains(err.Error(), "not restoring") {
		t.Fatalf("UnsealSeed: want a refusal to restore the old key, got %v", err)
	}
	if _, err := os.Stat(sp); err == nil {
		t.Fatal("the old sealed seed was restored over the vault's newer key")
	}

	out, err := captureStdout(func() error { return runPull("prod", []string{"app"}, false) })
	if err != nil {
		t.Fatalf("pull on A: %v\n%s", err, out)
	}
	if !strings.Contains(out, "FOO='bar-prod'") || !strings.Contains(out, "took it over") || !strings.Contains(out, "a newer post-quantum key") {
		t.Fatalf("pull output:\n%s", out)
	}
	mi, _ = vault.LoadMachineInfo()
	vpq := vaultPQ(t, s)
	if mi.PQ.Fingerprint != s.newFP || mi.PQ.PublicKey != vpq.PublicKey || mi.KeySource.PQSealer != "fido2" {
		t.Fatalf("A's machine-info not on the vault's key: %+v", mi.PQ)
	}
	blob, _ := os.ReadFile(sp)
	if base64.StdEncoding.EncodeToString(blob) != vpq.SealedSeed.Blob {
		t.Fatal("A's sealed seed is not the vault's published one")
	}
	if vault.FileExists(sp + ".prev") {
		t.Fatal("previous seed kept although no vault lists the old key")
	}
	// A second pull is plain (nothing to adopt).
	out, err = captureStdout(func() error { return runPull("prod", []string{"app"}, false) })
	if err != nil || strings.Contains(out, "took it over") {
		t.Fatalf("second pull: %v\n%s", err, out)
	}
}

// TestSharedIdentityKeepsSealedSeedPresent: same, but A still has its old
// sealed seed (the usual case): the unwrap takes over the vault's key too.
func TestSharedIdentityKeepsSealedSeedPresent(t *testing.T) {
	s := newSharedIdentity(t)
	gitRun(t, s.f.vaultPath, "pull", "--ff-only")
	mk, err := unwrapMasterKey(s.f.paths, "prod")
	if err != nil {
		t.Fatalf("unwrap on A: %v", err)
	}
	if !bytes.Equal(mk, s.f.mk["prod"]) {
		t.Fatal("wrong master key")
	}
	mi, _ := vault.LoadMachineInfo()
	if mi.PQ.Fingerprint != s.newFP {
		t.Fatalf("not adopted: %s", mi.PQ.Fingerprint)
	}
}

// TestSharedIdentityNotAdopted: a vault key that cannot be verified here is
// never taken over; A's state is unchanged and the error says the vault has
// the newer key (not the reverse) and does not blame a TPM migration.
func TestSharedIdentityNotAdopted(t *testing.T) {
	check := func(t *testing.T, s *sharedIdentity, want string) {
		t.Helper()
		id := s.f.self.ID
		beforeMI, beforeSealed := stateA(t, id)
		_, err := unwrapMasterKey(s.f.paths, "prod")
		if err == nil {
			t.Fatal("unwrap succeeded with an unverifiable vault key")
		}
		msg := err.Error()
		for _, w := range []string{"not adopting", "the vault has a newer post-quantum key " + s.newFP, "this computer still has " + s.oldFP, want} {
			if !strings.Contains(msg, w) {
				t.Fatalf("error lacks %q:\n%s", w, msg)
			}
		}
		if strings.Contains(msg, "TPM") || strings.Contains(msg, "previous post-quantum key") {
			t.Fatalf("error blames a TPM migration / calls the vault key previous:\n%s", msg)
		}
		afterMI, afterSealed := stateA(t, id)
		if !bytes.Equal(beforeMI, afterMI) || !bytes.Equal(beforeSealed, afterSealed) {
			t.Fatal("A's local pq state changed by a refused adoption")
		}
		sp, _ := keyprovider.SealedPath(id)
		if vault.FileExists(sp + ".prev") {
			t.Fatal(".prev written by a refused adoption")
		}
	}

	t.Run("other authenticator", func(t *testing.T) {
		s := newSharedIdentity(t)
		gitRun(t, s.f.vaultPath, "pull", "--ff-only")
		useAuthenticator(t, newFakeAuthenticator())
		check(t, s, "fake fido2: unseal failed")
	})

	t.Run("seed does not derive the published key", func(t *testing.T) {
		s := newSharedIdentity(t)
		gitRun(t, s.f.vaultPath, "pull", "--ff-only")
		// A sealed seed bound to the vault's fingerprint that unseals with
		// A's authenticator but is another ML-KEM seed.
		other, err := hybrid.GenerateMLKEMSeed()
		if err != nil {
			t.Fatal(err)
		}
		id := s.f.self.ID
		m := vaultMachine(t, s.f, id)
		legit, _ := base64.StdEncoding.DecodeString(m.PQ.SealedSeed.Blob)
		_, _, header, _, err := seal.DecodeBoundBlob(legit)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := fakeFIDO2Sealer{a: s.auth, machineID: id}.SealBound(other, header)
		if err != nil {
			t.Fatal(err)
		}
		blob := append(append([]byte{}, header...), payload...)
		if m.PQ.SealedSeed, err = keyprovider.PublishedSealedSeed(blob); err != nil {
			t.Fatal(err)
		}
		if err := vault.SaveMachineInfo(vault.GetVaultPaths(s.f.vaultPath, "").GetMachineInfoPath(id), m); err != nil {
			t.Fatal(err)
		}
		check(t, s, "unsealed seed does not match pq key "+s.newFP)
	})

	t.Run("no published sealed seed", func(t *testing.T) {
		s := newSharedIdentity(t)
		gitRun(t, s.f.vaultPath, "pull", "--ff-only")
		id := s.f.self.ID
		m := vaultMachine(t, s.f, id)
		m.PQ.SealedSeed = nil
		if err := vault.SaveMachineInfo(vault.GetVaultPaths(s.f.vaultPath, "").GetMachineInfoPath(id), m); err != nil {
			t.Fatal(err)
		}
		beforeMI, beforeSealed := stateA(t, id)
		_, err := unwrapMasterKey(s.f.paths, "prod")
		if err == nil || !strings.Contains(err.Error(), "publishes no sealed seed") || !strings.Contains(err.Error(), "newer post-quantum key") {
			t.Fatalf("want a no-sealed-seed refusal, got %v", err)
		}
		afterMI, afterSealed := stateA(t, id)
		if !bytes.Equal(beforeMI, afterMI) || !bytes.Equal(beforeSealed, afterSealed) {
			t.Fatal("A's local pq state changed")
		}
	})
}

// TestStaleWrapLocalNewer: the reverse case (this computer rotated, the
// vault's wrap is for the key it replaced) keeps the republish advice and
// calls the wrap's key the older one.
func TestStaleWrapLocalNewer(t *testing.T) {
	s := newSharedIdentity(t)
	// B is the computer that rotated; its vault clone is up to date, so put
	// back an old wrap there (as if the vault was not updated).
	testhome.Set(t, s.homeB)
	vB := filepath.Join(s.homeB, ".nvolt", "orgs", "acme", "vault")
	gitRun(t, vB, "checkout", "HEAD~1", "--", "app/wrapped_keys/prod/"+s.f.self.ID+".json", "machines/"+s.f.self.ID+".json")
	_, err := unwrapMasterKey(vault.GetVaultPaths(vB, "app"), "prod")
	if err == nil {
		t.Fatal("unwrap of a wrap for the replaced key succeeded")
	}
	msg := err.Error()
	for _, w := range []string{"older post-quantum key " + s.oldFP, "which this computer replaced with " + s.newFP, "--republish-pq"} {
		if !strings.Contains(msg, w) {
			t.Fatalf("error lacks %q:\n%s", w, msg)
		}
	}
	if strings.Contains(msg, "TPM") {
		t.Fatalf("fido2 machine: error mentions the TPM migration:\n%s", msg)
	}
}

func TestHistoryLimitBySealer(t *testing.T) {
	if !strings.Contains(historyLimit("tpm"), "token store") {
		t.Fatal("tpm wording")
	}
	for _, s := range []string{"fido2", "software", "keychain"} {
		if strings.Contains(historyLimit(s), "token store") {
			t.Fatalf("%s: TPM wording: %s", s, historyLimit(s))
		}
	}
	if !strings.Contains(historyLimit("fido2"), "FIDO2 credential") {
		t.Fatal("fido2 wording")
	}
}

// TestSharedIdentityKeepsPrevForOtherVault: A also belongs to a vault that
// B never saw (./.nvolt here), still on the old key with a v2 wrap for it.
// The adoption keeps the previous seed in <id>.sealed.prev, and a plain
// `machine upgrade` then moves that vault over and drops it.
func TestSharedIdentityKeepsPrevForOtherVault(t *testing.T) {
	s := newSharedIdentity(t)
	id := s.f.self.ID
	t.Chdir(t.TempDir())
	local := filepath.Join(".", ".nvolt")
	if err := vault.InitializeVaultDirectory(local); err != nil {
		t.Fatal(err)
	}
	lp := vault.GetVaultPaths(local, "")
	miA, _ := vault.LoadMachineInfo()
	if err := vault.AddMachineToVault(lp, miA); err != nil {
		t.Fatal(err)
	}
	mk := []byte("0123456789abcdef0123456789abcdef")
	if err := vault.WrapMasterKeyForMachines(lp, "dev", mk, id, true); err != nil {
		t.Fatal(err)
	}
	if v := wrapVersionOf(t, lp.GetWrappedKeyPath("dev", id)); v != 2 {
		t.Fatalf("fixture: local wrap version %d, want 2", v)
	}

	gitRun(t, s.f.vaultPath, "pull", "--ff-only")
	out, err := captureStdout(func() error {
		_, err := unwrapMasterKey(s.f.paths, "prod")
		return err
	})
	if err != nil {
		t.Fatalf("unwrap org vault on A: %v\n%s", err, out)
	}
	sp, _ := keyprovider.SealedPath(id)
	if !vault.FileExists(sp+".prev") || !strings.Contains(out, "still list(s) the previous key") {
		t.Fatalf("previous seed not kept for the local vault:\n%s", out)
	}
	if out, err := upgrade(t, "auto", false); err != nil {
		t.Fatalf("machine upgrade to finish: %v\n%s", err, out)
	}
	if vault.FileExists(sp + ".prev") {
		t.Fatal(".prev not dropped after machine upgrade")
	}
	if got := vaultMachineAt(t, local, id).PQ.Fingerprint; got != s.newFP {
		t.Fatalf("local vault still on %s", got)
	}
	got, err := unwrapMasterKey(lp, "dev")
	if err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("local vault after upgrade: %v", err)
	}
}

func vaultMachineAt(t *testing.T, vaultPath, id string) *types.MachineInfo {
	t.Helper()
	var m types.MachineInfo
	readJSON(t, vault.GetVaultPaths(vaultPath, "").GetMachineInfoPath(id), &m)
	return &m
}

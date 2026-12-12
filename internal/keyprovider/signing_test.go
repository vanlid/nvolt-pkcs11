package keyprovider

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"testing"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/types"
)

// pqMachine is a software machine with a pq key; it returns the machine and
// its classical and pq keys.
func pqMachine(t *testing.T) (*types.MachineInfo, hybrid.ClassicalKey, hybrid.PQKey) {
	t.Helper()
	mi, _ := newSoftwareMachine(t)
	installPQ(t, mi)
	priv, err := vault.LoadPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	pq, err := LoadPQKey(mi.ID)
	if err != nil || pq == nil {
		t.Fatalf("LoadPQKey: %v", err)
	}
	return mi, vault.ClassicalKeyFromDecrypter(priv), pq
}

func TestEnsureSigningInfoCreatesOnce(t *testing.T) {
	mi, _, _ := pqMachine(t)
	si, err := EnsureSigningInfo(mi)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := SigningPath(mi.ID)
	st1, err := os.Stat(p)
	if err != nil {
		t.Fatalf("local signing seed: %v", err)
	}
	if runtime.GOOS != "windows" && st1.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st1.Mode().Perm())
	}
	home, _ := vault.LoadMachineInfo()
	if home.Signing == nil || home.Signing.Fingerprint != si.Fingerprint {
		t.Fatal("machine-info.json lacks the signing block")
	}
	before, _ := os.ReadFile(p)
	si2, err := EnsureSigningInfo(home)
	if err != nil {
		t.Fatal(err)
	}
	if si2.Public != si.Public {
		t.Fatal("second call made a new signing key")
	}
	after, _ := os.ReadFile(p)
	if string(before) != string(after) {
		t.Fatal("second call rewrote the local seed")
	}
	// a lost local file is restored from machine-info (same key)
	_ = os.Remove(p)
	if si3, err := EnsureSigningInfo(home); err != nil || si3.Public != si.Public {
		t.Fatalf("restore: %v", err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("local seed not restored")
	}
}

func TestEnsureSigningInfoNeedsPQ(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	if _, err := EnsureSigningInfo(mi); !errors.Is(err, ErrNoPQForSigning) {
		t.Fatalf("want ErrNoPQForSigning, got %v", err)
	}
	if err := ErrNoPQForSigning.Error(); err != "signed vaults need a post-quantum key on this machine: run 'pqvolt machine upgrade' first, or create the vault with --unsigned" {
		t.Fatalf("text: %s", err)
	}
}

func TestLoadSignerFromPublishedCopy(t *testing.T) {
	mi, ck, pq := pqMachine(t)
	si, err := EnsureSigningInfo(mi)
	if err != nil {
		t.Fatal(err)
	}
	k, err := LoadSigner(mi, ck, pq)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := members.PublicFrom(si.Public)
	if !k.Public().Equal(want) {
		t.Fatal("signer key differs from the published key")
	}
	k.Wipe()
	p, _ := SigningPath(mi.ID)
	_ = os.Remove(p)
	k, err = LoadSigner(mi, ck, pq)
	if err != nil {
		t.Fatalf("from the published copy: %v", err)
	}
	if !k.Public().Equal(want) {
		t.Fatal("published copy gave another key")
	}
	k.Wipe()
}

func TestLoadSignerRejectsOtherSeed(t *testing.T) {
	mi, ck, pq := pqMachine(t)
	if _, err := EnsureSigningInfo(mi); err != nil {
		t.Fatal(err)
	}
	// another machine's wrapped seed (made for its own keys) in our file
	priv, _ := nvcrypto.GenerateRSAKeypair()
	pub, _ := nvcrypto.EncodePublicKeyPEM(&priv.PublicKey)
	fp, _ := nvcrypto.GenerateFingerprint(&priv.PublicKey)
	seed, _ := hybrid.GenerateMLKEMSeed()
	_, ek, _ := hybrid.NewMLKEMKeyFromSeed(seed)
	other := &types.MachineInfo{ID: mi.ID, PublicKey: string(pub), Fingerprint: fp,
		PQ: &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek), Fingerprint: hybrid.Fingerprint(ek)}}
	sseed, _ := sign.GenerateSeed()
	osi, err := members.NewSigningInfo(other, sseed)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(osi.WrappedSeed)
	p, _ := SigningPath(mi.ID)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if k, err := LoadSigner(mi, ck, pq); err == nil {
		k.Wipe()
		t.Fatal("a seed wrapped for other keys must not load")
	}
}

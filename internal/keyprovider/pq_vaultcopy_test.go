package keyprovider

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"encoding/base64"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// installBoundPQ seals a fresh seed as a bound blob (local cache) and records
// pq (with sealed_seed when publish) in machine-info.json.
func installBoundPQ(t *testing.T, mi *types.MachineInfo, publish bool) ([]byte, []byte) {
	t.Helper()
	src := &types.KeySource{Source: "software", PQSealer: "software"}
	s, err := SealerFor(mi.ID, src)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := hybrid.GenerateMLKEMSeed()
	_, ek, _ := hybrid.NewMLKEMKeyFromSeed(seed)
	fp := hybrid.Fingerprint(ek)
	blob, err := seal.SealSeedBound(s, seed, seal.Binding{MachineID: mi.ID, PQFingerprint: fp})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := SealedPath(mi.ID)
	if err := seal.WriteSealed(p, blob); err != nil {
		t.Fatal(err)
	}
	mi.KeySource = src
	mi.PQ = &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek), Fingerprint: fp, Sealer: "software"}
	if publish {
		if mi.PQ.SealedSeed, err = PublishedSealedSeed(blob); err != nil {
			t.Fatal(err)
		}
	}
	hp, _ := vault.GetHomePaths()
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
	return seed, blob
}

func TestUnsealPrefersLocalCache(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	seed, _ := installBoundPQ(t, mi, true)
	called := false
	VaultSealedSeeds = func(string) []*types.SealedSeed { called = true; return nil }
	t.Cleanup(func() { VaultSealedSeeds = nil })
	got, err := UnsealSeed(mi.ID, mi.KeySource)
	if err != nil || !bytes.Equal(got, seed) || called {
		t.Fatalf("local: %v called=%v", err, called)
	}
}

func TestUnsealFallsBackToPublishedCopy(t *testing.T) {
	for _, damage := range []string{"missing", "corrupt"} {
		t.Run(damage, func(t *testing.T) {
			mi, _ := newSoftwareMachine(t)
			seed, blob := installBoundPQ(t, mi, true)
			p, _ := SealedPath(mi.ID)
			if damage == "missing" {
				os.Remove(p)
			} else {
				os.WriteFile(p, []byte("NVPQ2garbage"), 0o600)
			}
			got, err := UnsealSeed(mi.ID, mi.KeySource)
			if err != nil || !bytes.Equal(got, seed) {
				t.Fatalf("fallback: %v", err)
			}
			// the local cache is restored from the published copy
			if b, err := os.ReadFile(p); err != nil || !bytes.Equal(b, blob) {
				t.Fatalf("cache not restored: %v", err)
			}
			k, err := LoadPQKey(mi.ID)
			if err != nil || k == nil {
				t.Fatalf("LoadPQKey: %v", err)
			}
		})
	}
}

func TestUnsealFallsBackToVaultCopy(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	seed, blob := installBoundPQ(t, mi, false) // machine-info has no copy
	p, _ := SealedPath(mi.ID)
	os.Remove(p)
	if _, err := UnsealSeed(mi.ID, mi.KeySource); err == nil {
		t.Fatal("no copy anywhere: must fail")
	}
	pub, _ := PublishedSealedSeed(blob)
	var asked string
	VaultSealedSeeds = func(id string) []*types.SealedSeed { asked = id; return []*types.SealedSeed{pub} }
	t.Cleanup(func() { VaultSealedSeeds = nil })
	got, err := UnsealSeed(mi.ID, mi.KeySource)
	if err != nil || !bytes.Equal(got, seed) || asked != mi.ID {
		t.Fatalf("vault copy: %v (asked %q)", err, asked)
	}
}

func TestPublishedCopyRefusals(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	_, _ = installBoundPQ(t, mi, false)
	p, _ := SealedPath(mi.ID)
	os.Remove(p)

	// another machine's blob (same software key file here, so only the
	// binding stops it)
	src := &types.KeySource{Source: "software", PQSealer: "software"}
	s, _ := SealerFor(mi.ID, src)
	seedB, _ := hybrid.GenerateMLKEMSeed()
	_, ekB, _ := hybrid.NewMLKEMKeyFromSeed(seedB)
	blobB, _ := seal.SealSeedBound(s, seedB, seal.Binding{MachineID: "other-machine", PQFingerprint: hybrid.Fingerprint(ekB)})
	pubB, _ := PublishedSealedSeed(blobB)
	// an unbound (NVPQ1) blob published by hand
	old, _ := seal.SealSeed(s, seedB)
	unbound := &types.SealedSeed{V: 1, Sealer: "software", Blob: base64.StdEncoding.EncodeToString(old)}
	for name, c := range map[string]*types.SealedSeed{
		"other machine": pubB,
		"unbound":       unbound,
		"bad version":   {V: 9, Sealer: "software", Blob: pubB.Blob},
		"wrong sealer":  {V: 1, Sealer: "fido2", Blob: pubB.Blob},
		"not base64":    {V: 1, Sealer: "software", Blob: "!!"},
	} {
		VaultSealedSeeds = func(string) []*types.SealedSeed { return []*types.SealedSeed{c} }
		_, err := UnsealSeed(mi.ID, mi.KeySource)
		if err == nil || !strings.Contains(err.Error(), "published copy") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	VaultSealedSeeds = nil
}

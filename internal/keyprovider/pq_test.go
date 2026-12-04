package keyprovider

import (
	"bytes"
	"crypto/mlkem"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// newSoftwareMachine sets up a temp HOME with a software machine identity.
func newSoftwareMachine(t *testing.T) (*types.MachineInfo, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("NVOLT_CONFIG", "")
	mi, err := vault.InitializeMachine("pqtest")
	if err != nil {
		t.Fatalf("InitializeMachine: %v", err)
	}
	return mi, home
}

func TestLoadPQKeyNoPQ(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	pq, err := LoadPQKey(mi.ID)
	if err != nil {
		t.Fatalf("LoadPQKey: %v", err)
	}
	if pq != nil {
		t.Fatal("machine without pq_sealer must yield a nil PQ key")
	}
}

func TestSealedPathMatchesCore(t *testing.T) {
	mi, home := newSoftwareMachine(t)
	p, err := SealedPath(mi.ID)
	if err != nil {
		t.Fatal(err)
	}
	if want := seal.SealedPath(home, mi.ID); p != want {
		t.Fatalf("SealedPath = %s, want %s", p, want)
	}
}

// installPQ seals a fresh seed with the software sealer and records it in
// machine-info.json the way `machine upgrade` does. Returns the seed.
func installPQ(t *testing.T, mi *types.MachineInfo) []byte {
	t.Helper()
	src := &types.KeySource{Source: "software", PQSealer: "software"}
	s, err := SealerFor(mi.ID, src)
	if err != nil {
		t.Fatalf("SealerFor: %v", err)
	}
	seed, err := hybrid.GenerateMLKEMSeed()
	if err != nil {
		t.Fatal(err)
	}
	blob, err := seal.SealSeed(s, seed)
	if err != nil {
		t.Fatal(err)
	}
	p, err := SealedPath(mi.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := seal.WriteSealed(p, blob); err != nil {
		t.Fatal(err)
	}
	_, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	mi.KeySource = src
	mi.PQ = &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek), Fingerprint: hybrid.Fingerprint(ek), Sealer: "software"}
	hp, _ := vault.GetHomePaths()
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
	return seed
}

func TestLoadPQKeySoftware(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	seed := installPQ(t, mi)
	pq, err := LoadPQKey(mi.ID)
	if err != nil {
		t.Fatalf("LoadPQKey: %v", err)
	}
	if pq == nil {
		t.Fatal("want a PQ key")
	}
	// Encapsulate to the published key and decapsulate with the loaded one.
	_, ek, _ := hybrid.NewMLKEMKeyFromSeed(seed)
	want, ct := encapsulate(t, ek)
	got, err := pq.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("decapsulated secret differs")
	}
}

func TestLoadPQKeyMissingSealedFile(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	installPQ(t, mi)
	p, _ := SealedPath(mi.ID)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPQKey(mi.ID); err == nil || !strings.Contains(err.Error(), p) {
		t.Fatalf("want an error naming %s, got %v", p, err)
	}
}

func TestLoadPQKeyPublicKeyMismatch(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	installPQ(t, mi)
	other, _ := hybrid.GenerateMLKEMSeed()
	_, ek, _ := hybrid.NewMLKEMKeyFromSeed(other)
	mi.PQ.PublicKey = base64.StdEncoding.EncodeToString(ek)
	hp, _ := vault.GetHomePaths()
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPQKey(mi.ID); err == nil {
		t.Fatal("want an error when the sealed seed does not match machine-info pq.public_key")
	}
}

func TestLoadPQKeyWrongMachineID(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	installPQ(t, mi)
	if _, err := LoadPQKey("someone-else"); err == nil {
		t.Fatal("want an error for a machine id that is not this machine")
	}
}

func TestSealerForSoftwareRoundTrip(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	s, err := SealerFor(mi.ID, &types.KeySource{PQSealer: "software"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Name() != "software" {
		t.Fatalf("name %q", s.Name())
	}
	seed := bytes.Repeat([]byte{7}, 64)
	blob, err := seal.SealSeed(s, seed)
	if err != nil {
		t.Fatal(err)
	}
	got, err := seal.UnsealSeed(s, blob)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("round trip: %v", err)
	}
}

func TestSealerForSoftwareNeedsPrivateKey(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	hp, _ := vault.GetHomePaths()
	if err := os.Remove(hp.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if _, err := SealerFor(mi.ID, &types.KeySource{PQSealer: "software"}); err == nil {
		t.Fatal("software sealer without private_key.pem must fail")
	}
}

func TestSealerForNotBuilt(t *testing.T) {
	newSoftwareMachine(t)
	for _, name := range []string{"tpm", "fido2"} {
		_, err := SealerFor("m", &types.KeySource{PQSealer: name})
		if !errors.Is(err, ErrSealerNotBuilt) {
			t.Fatalf("%s: want ErrSealerNotBuilt, got %v", name, err)
		}
	}
	// Building the keychain sealer touches nothing; it exists on macOS only.
	s, err := SealerFor("m", &types.KeySource{PQSealer: "keychain"})
	if runtime.GOOS == "darwin" {
		if err != nil || s.Name() != SealerKeychain {
			t.Fatalf("keychain sealer on macOS: %v", err)
		}
	} else if err == nil {
		t.Fatal("keychain sealer outside macOS; want an error")
	}
	for _, src := range []*types.KeySource{nil, {}, {PQSealer: "rot13"}} {
		if _, err := SealerFor("m", src); err == nil {
			t.Fatalf("want an error for %+v", src)
		}
	}
}

func TestSealedPathUnderNvoltConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NVOLT_CONFIG", dir)
	p, err := SealedPath("m1")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "pq", "m1.sealed"); p != want {
		t.Fatalf("got %s want %s", p, want)
	}
}

func encapsulate(t *testing.T, ek []byte) (ss, ct []byte) {
	t.Helper()
	k, err := mlkem.NewEncapsulationKey768(ek)
	if err != nil {
		t.Fatal(err)
	}
	ss, ct = k.Encapsulate()
	return ss, ct
}

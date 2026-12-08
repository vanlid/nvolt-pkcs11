package keyprovider

import (
	"bytes"
	"crypto/mlkem"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/testhome"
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
	testhome.Set(t, home)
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

func TestSealerForTPMAndFIDO2InThisBuild(t *testing.T) {
	newSoftwareMachine(t)
	// tpm needs a PKCS#11 key source, in every build.
	if _, err := SealerFor("m", &types.KeySource{PQSealer: SealerTPM}); err == nil ||
		!strings.Contains(err.Error(), "--sealer software") {
		t.Fatalf("tpm on a software machine: want an error suggesting --sealer software, got %v", err)
	}
	// fido2: Windows (webauthn.dll) or libfido2 (macOS/Linux); building it
	// touches no security key.
	s, err := SealerFor("m", &types.KeySource{PQSealer: SealerFIDO2})
	switch {
	case runtime.GOOS == "windows":
		if err != nil && !strings.Contains(err.Error(), "WebAuthn") {
			t.Fatalf("fido2 on Windows: %v", err)
		}
		if err == nil && s.Name() != SealerFIDO2 {
			t.Fatalf("fido2 sealer Name() = %q", s.Name())
		}
	case fido2Available() == nil:
		if err != nil || s.Name() != SealerFIDO2 {
			t.Fatalf("fido2 with libfido2 loadable: %v", err)
		}
	default:
		if err == nil || !(strings.Contains(err.Error(), "libfido2") || strings.Contains(err.Error(), "no FIDO2 support")) {
			t.Fatalf("fido2 without libfido2: want a libfido2 error, got %v", err)
		}
		if !strings.Contains(err.Error(), "--sealer software") {
			t.Fatalf("fido2 without libfido2 on a software machine: want the --sealer software suggestion, got %v", err)
		}
	}
	// Building the keychain sealer touches nothing; it exists on macOS only.
	s, err = SealerFor("m", &types.KeySource{PQSealer: "keychain"})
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

// fakeNamedSealer is a stand-in sealer that records Close.
type fakeNamedSealer struct {
	name   string
	closed int
}

func (f *fakeNamedSealer) Name() string                    { return f.name }
func (f *fakeNamedSealer) Seal(b []byte) ([]byte, error)   { return append([]byte(nil), b...), nil }
func (f *fakeNamedSealer) Unseal(b []byte) ([]byte, error) { return append([]byte(nil), b...), nil }
func (f *fakeNamedSealer) Close() error                    { f.closed++; return nil }

// stubSealerConstructors replaces the tpm/fido2 constructors with fakes that
// record their arguments.
func stubSealerConstructors(t *testing.T) (tpmSrc **types.KeySource, tpmID, fidoID *string, tpm, fido *fakeNamedSealer) {
	t.Helper()
	oldT, oldF := newTPMSealer, newFIDO2SealerFn
	t.Cleanup(func() { newTPMSealer, newFIDO2SealerFn = oldT, oldF })
	tpm, fido = &fakeNamedSealer{name: SealerTPM}, &fakeNamedSealer{name: SealerFIDO2}
	var gotSrc *types.KeySource
	var gotTPMID, gotFIDOID string
	newTPMSealer = func(src *types.KeySource, machineID string) (seal.Sealer, error) {
		gotSrc, gotTPMID = src, machineID
		return tpm, nil
	}
	newFIDO2SealerFn = func(machineID string) (seal.Sealer, error) {
		gotFIDOID = machineID
		return fido, nil
	}
	return &gotSrc, &gotTPMID, &gotFIDOID, tpm, fido
}

// TestSealerForPKCS11WolfIsTPM: --sealer auto on a machine whose key is on
// the wolfPKCS11 TPM module picks tpm, and SealerFor builds the PKCS#11
// sealer on that same key source.
func TestSealerForPKCS11WolfIsTPM(t *testing.T) {
	gotSrc, gotID, _, tpm, _ := stubSealerConstructors(t)
	for _, mod := range []string{"embedded", `C:\Program Files\nvolt\wolfpkcs11.dll`, "/usr/lib/libwolfpkcs11.so"} {
		src := types.KeySource{Source: sourcePKCS11, Module: mod, URI: "pkcs11:token=nvolt;id=%01", PinMode: "env"}
		name, err := AutoSealer(&src)
		if err != nil || name != SealerTPM {
			t.Fatalf("%s: AutoSealer = %q, %v; want tpm", mod, name, err)
		}
		src.PQSealer = name
		s, err := SealerFor("pc-1", &src)
		if err != nil || s != tpm {
			t.Fatalf("%s: SealerFor = %v, %v; want the tpm sealer", mod, s, err)
		}
		if *gotID != "pc-1" || (*gotSrc).Module != mod || (*gotSrc).URI != src.URI || (*gotSrc).PinMode != "env" {
			t.Fatalf("%s: tpm sealer built with %q %+v", mod, *gotID, **gotSrc)
		}
	}
}

// TestSealerForPKCS11OpenSCIsFIDO2: --sealer auto on a YubiKey PIV machine
// (OpenSC module) picks fido2, built with a fresh credential.
func TestSealerForPKCS11OpenSCIsFIDO2(t *testing.T) {
	_, _, gotID, _, fido := stubSealerConstructors(t)
	for _, mod := range []string{`C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll`, "/usr/lib/opensc-pkcs11.so"} {
		src := types.KeySource{Source: sourcePKCS11, Module: mod, URI: "pkcs11:token=PIV;id=%03"}
		name, err := AutoSealer(&src)
		if err != nil || name != SealerFIDO2 {
			t.Fatalf("%s: AutoSealer = %q, %v; want fido2", mod, name, err)
		}
		src.PQSealer = name
		s, err := SealerFor("pc-2", &src)
		if err != nil || s != fido || *gotID != "pc-2" {
			t.Fatalf("%s: SealerFor = %v, %v (id %q); want the fido2 sealer", mod, s, err, *gotID)
		}
	}
}

func TestAutoSealerOthers(t *testing.T) {
	cases := []struct {
		src  *types.KeySource
		want string
	}{
		{nil, SealerSoftware},
		{&types.KeySource{}, SealerSoftware},
		{&types.KeySource{Source: "software"}, SealerSoftware},
		{&types.KeySource{Source: types.KeySourceSecureEnclave}, SealerKeychain},
	}
	for _, c := range cases {
		if got, err := AutoSealer(c.src); err != nil || got != c.want {
			t.Fatalf("%+v: %q, %v; want %q", c.src, got, err, c.want)
		}
	}
	if _, err := AutoSealer(&types.KeySource{Source: sourcePKCS11, Module: "/usr/lib/softhsm/libsofthsm2.so"}); err == nil {
		t.Fatal("unknown PKCS#11 module: want an error asking for --sealer")
	}
}

// TestUnsealSeedClosesSealer: UnsealSeed releases the sealer it built (the
// tpm sealer's hold on the shared PKCS#11 session).
func TestUnsealSeedClosesSealer(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	_, _, _, tpm, _ := stubSealerConstructors(t)
	src := &types.KeySource{Source: sourcePKCS11, Module: "embedded", URI: "pkcs11:token=t;id=%01", PQSealer: SealerTPM}
	seed := bytes.Repeat([]byte{7}, 64)
	blob, err := seal.SealSeed(tpm, seed)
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
	got, err := UnsealSeed(mi.ID, src)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("UnsealSeed: %v", err)
	}
	if tpm.closed != 1 {
		t.Fatalf("sealer closed %d times, want 1", tpm.closed)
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

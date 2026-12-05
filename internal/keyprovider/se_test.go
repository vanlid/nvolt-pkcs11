package keyprovider

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// memSealer is an in-memory stand-in for the keychain sealer: it keeps the
// seed in a map (the "keychain") and returns a reference payload.
type memSealer struct {
	store   map[string][]byte
	account string
	failOn  string // "seal" makes Seal fail
	deleted bool
}

func (m *memSealer) Name() string { return SealerKeychain }
func (m *memSealer) Seal(seed []byte) ([]byte, error) {
	if m.failOn == "seal" {
		return nil, ErrKeychainLocked
	}
	m.store[m.account] = append([]byte(nil), seed...)
	return []byte("ref:" + m.account), nil
}
func (m *memSealer) Unseal(p []byte) ([]byte, error) {
	s, ok := m.store[strings.TrimPrefix(string(p), "ref:")]
	if !ok {
		return nil, errors.New("not found")
	}
	return append([]byte(nil), s...), nil
}
func (m *memSealer) Delete() error { delete(m.store, m.account); m.deleted = true; return nil }

// softSE replaces the Secure Enclave with a software P-256 key whose "blob"
// is the raw private scalar.
type softSE struct{ keys map[string]*ecdh.PrivateKey }

func (s *softSE) create(blobPath string) (hybrid.ClassicalKey, []byte, error) {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(blobPath, k.Bytes(), 0o600); err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(k.PublicKey())
	if err != nil {
		return nil, nil, err
	}
	return hybrid.NewSoftwareP256Key(k), der, nil
}

func (s *softSE) open(blobPath string) (hybrid.ClassicalKey, error) {
	b, err := os.ReadFile(blobPath)
	if err != nil {
		return nil, err
	}
	k, err := ecdh.P256().NewPrivateKey(b)
	if err != nil {
		return nil, err
	}
	return hybrid.NewSoftwareP256Key(k), nil
}

// fakeSE swaps the Secure Enclave and keychain hooks for software stand-ins.
func fakeSE(t *testing.T) (*softSE, map[string][]byte, *[]*memSealer) {
	t.Helper()
	se := &softSE{}
	store := map[string][]byte{}
	var sealers []*memSealer
	oldNew, oldOpen, oldKC := newSEKey, openSEKey, keychainSealerFor
	newSEKey = se.create
	openSEKey = se.open
	keychainSealerFor = func(id string) (sealerWithDelete, error) {
		m := &memSealer{store: store, account: id}
		sealers = append(sealers, m)
		return m, nil
	}
	t.Cleanup(func() { newSEKey, openSEKey, keychainSealerFor = oldNew, oldOpen, oldKC })
	return se, store, &sealers
}

func tempHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	testhome.Set(t, home)
	t.Setenv("NVOLT_CONFIG", "")
	return home
}

func TestInitSecureEnclaveMachine(t *testing.T) {
	home := tempHome(t)
	_, store, _ := fakeSE(t)

	mi, err := InitSecureEnclaveMachine("mac")
	if err != nil {
		t.Fatalf("InitSecureEnclaveMachine: %v", err)
	}
	if mi.KeyType != "p256" || mi.KeySource == nil || mi.KeySource.Source != types.KeySourceSecureEnclave || mi.KeySource.PQSealer != SealerKeychain {
		t.Fatalf("machine info: key_type %q key_source %+v", mi.KeyType, mi.KeySource)
	}
	if mi.PQ == nil || mi.PQ.Alg != model.AlgMLKEM || mi.PQ.Sealer != SealerKeychain {
		t.Fatalf("pq block: %+v", mi.PQ)
	}
	if !strings.HasPrefix(mi.ID, "mac-") {
		t.Fatalf("machine id %q", mi.ID)
	}
	// Stored identity equals the returned one.
	saved, err := vault.LoadMachineInfo()
	if err != nil || saved.ID != mi.ID || saved.PQ == nil || saved.PQ.PublicKey != mi.PQ.PublicKey {
		t.Fatalf("machine-info.json: %+v %v", saved, err)
	}
	// SE blob at ~/.nvolt/se/<id>.key, 0600, no temp files left.
	blob := filepath.Join(home, ".nvolt", "se", mi.ID+".key")
	if p, _ := SEBlobPath(mi.ID); p != blob {
		t.Fatalf("SEBlobPath = %s, want %s", p, blob)
	}
	st, err := os.Stat(blob)
	if err != nil {
		t.Fatalf("SE blob: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("SE blob mode %v", st.Mode().Perm())
	}
	entries, _ := os.ReadDir(filepath.Dir(blob))
	if len(entries) != 1 {
		t.Fatalf("se dir has %d entries, want only the blob", len(entries))
	}
	if _, ok := store[mi.ID]; !ok {
		t.Fatal("seed not stored under account = machine id")
	}
	if ok, err := vault.IsMachineInitialized(); err != nil || !ok {
		t.Fatalf("SE machine must count as initialized: %v %v", ok, err)
	}

	// Full v2 round trip through the loaders: wrap to the published
	// identity, open with LoadClassicalKey + LazyPQKey.
	ck, closeFn, err := LoadClassicalKey()
	if err != nil {
		t.Fatalf("LoadClassicalKey: %v", err)
	}
	defer closeFn()
	if ck.KeyType() != "p256" {
		t.Fatalf("classical key type %q", ck.KeyType())
	}
	pq, err := LazyPQKey(mi.ID)
	if err != nil || pq == nil {
		t.Fatalf("LazyPQKey: %v %v", pq, err)
	}
	dir := t.TempDir()
	v := vaultops.Vault{MachinesDir: filepath.Join(dir, "machines"), WrappedKeysDir: filepath.Join(dir, "wrapped_keys"), SecretsDir: filepath.Join(dir, "secrets")}
	if err := os.MkdirAll(v.MachinesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := v.AddMachine(mi); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(v.MachinesDir, model.MarkerFileName)); err != nil {
		t.Fatalf("adding a p256 machine must write the hybrid marker: %v", err)
	}
	mk := bytes.Repeat([]byte{7}, 32)
	if err := v.WrapFor(mi, "default", mk, mi.ID); err != nil {
		t.Fatal(err)
	}
	got, err := v.Unwrap("default", mi.ID, ck, pq)
	if err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("unwrap: %v", err)
	}

	// A second init refuses (never replaces an identity).
	if _, err := InitSecureEnclaveMachine("mac"); err == nil || !strings.Contains(err.Error(), "already initialized") {
		t.Fatalf("second init: %v", err)
	}
}

// Review focus 5: the keychain store failing (locked over ssh) leaves no
// half machine: no machine-info, no SE blob, no sealed file.
func TestInitSecureEnclaveMachineRollsBackOnKeychainFailure(t *testing.T) {
	home := tempHome(t)
	_, _, sealers := fakeSE(t)
	inner := keychainSealerFor
	keychainSealerFor = func(id string) (sealerWithDelete, error) {
		s, err := inner(id)
		s.(*memSealer).failOn = "seal"
		return s, err
	}

	_, err := InitSecureEnclaveMachine("mac")
	if !errors.Is(err, ErrKeychainLocked) {
		t.Fatalf("want ErrKeychainLocked, got %v", err)
	}
	if len(*sealers) != 1 {
		t.Fatalf("sealer built %d times", len(*sealers))
	}
	for _, p := range []string{
		filepath.Join(home, ".nvolt", "machines", "machine-info.json"),
		filepath.Join(home, ".nvolt", "pq"),
	} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s left behind (%v)", p, err)
		}
	}
	entries, _ := os.ReadDir(filepath.Join(home, ".nvolt", "se"))
	if len(entries) != 0 {
		t.Errorf("SE blob left behind: %d entries", len(entries))
	}
}

// A failure after the keychain item was written removes it again.
func TestInitSecureEnclaveMachineRollsBackKeychainItem(t *testing.T) {
	home := tempHome(t)
	_, store, sealers := fakeSE(t)
	// The sealed seed cannot be written (after the keychain item was): its
	// directory ~/.nvolt/pq is a file.
	if err := os.MkdirAll(filepath.Join(home, ".nvolt"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".nvolt", "pq"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := InitSecureEnclaveMachine("mac"); err == nil {
		t.Fatal("init must fail")
	}
	if len(store) != 0 {
		t.Fatalf("keychain item left behind: %v", store)
	}
	if len(*sealers) == 0 || !(*sealers)[0].deleted {
		t.Fatal("keychain item must be deleted on rollback")
	}
	if entries, _ := os.ReadDir(filepath.Join(home, ".nvolt", "se")); len(entries) != 0 {
		t.Errorf("SE blob left behind")
	}
	if _, err := os.Stat(filepath.Join(home, ".nvolt", "machines", "machine-info.json")); !os.IsNotExist(err) {
		t.Errorf("machine-info.json written by a failed init")
	}
}

func TestLoadClassicalKeySoftwareRSA(t *testing.T) {
	newSoftwareMachine(t)
	ck, closeFn, err := LoadClassicalKey()
	if err != nil {
		t.Fatalf("LoadClassicalKey: %v", err)
	}
	defer closeFn()
	if ck.KeyType() != "rsa" {
		t.Fatalf("key type %q", ck.KeyType())
	}
}

func TestLoadClassicalKeySERequiresP256(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	mi.KeySource = &types.KeySource{Source: types.KeySourceSecureEnclave}
	hp, _ := vault.GetHomePaths()
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadClassicalKey(); err == nil || !strings.Contains(err.Error(), "p256") {
		t.Fatalf("SE key source with key_type rsa: %v", err)
	}
	// LoadDecrypter must not fall back to a software RSA key for it either.
	if _, _, err := LoadDecrypter(); err == nil || !strings.Contains(err.Error(), "Secure Enclave") {
		t.Fatalf("LoadDecrypter on an SE machine: %v", err)
	}
}

// Carried from Task 1: the PQ key is only unsealed when a v2 wrap is opened,
// so v1-only work never touches the sealer (a locked keychain over ssh).
func TestLazyPQKeyUnsealsOnlyOnUse(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	seed := installPQ(t, mi)
	sp, _ := SealedPath(mi.ID)
	blob, err := os.ReadFile(sp)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(sp); err != nil {
		t.Fatal(err)
	}
	pq, err := LazyPQKey(mi.ID)
	if err != nil || pq == nil {
		t.Fatalf("LazyPQKey must not unseal: %v %v", pq, err)
	}
	_, ek, _ := hybrid.NewMLKEMKeyFromSeed(seed)
	_, ct := encapsulate(t, ek)
	if _, err := pq.Decapsulate(ct); err == nil || !strings.Contains(err.Error(), sp) {
		t.Fatalf("use without the sealed file must fail naming it: %v", err)
	}
	if err := os.WriteFile(sp, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	want, ct := encapsulate(t, ek)
	got, err := pq.Decapsulate(ct)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("decapsulate after restoring: %v", err)
	}
}

func TestLazyPQKeyNilWithoutPQ(t *testing.T) {
	mi, _ := newSoftwareMachine(t)
	pq, err := LazyPQKey(mi.ID)
	if err != nil || pq != nil {
		t.Fatalf("machine without pq: %v %v", pq, err)
	}
}

func TestKeychainLockedMessage(t *testing.T) {
	const want = "login keychain is locked (ssh session?) — run: security unlock-keychain ~/Library/Keychains/login.keychain-db"
	if ErrKeychainLocked.Error() != want {
		t.Fatalf("ErrKeychainLocked = %q", ErrKeychainLocked.Error())
	}
}

// M5: a bad --name is refused before the Secure Enclave or keychain is
// touched (the name becomes part of se/<id>.key and pq/<id>.sealed).
func TestInitSecureEnclaveMachineRejectsBadName(t *testing.T) {
	testhome.Set(t, t.TempDir())
	t.Setenv("NVOLT_CONFIG", "")
	oldNew, oldKC := newSEKey, keychainSealerFor
	newSEKey = func(string) (hybrid.ClassicalKey, []byte, error) {
		t.Fatal("Secure Enclave touched for a bad name")
		return nil, nil, nil
	}
	keychainSealerFor = func(string) (sealerWithDelete, error) {
		t.Fatal("keychain touched for a bad name")
		return nil, nil
	}
	t.Cleanup(func() { newSEKey, keychainSealerFor = oldNew, oldKC })
	for _, name := range []string{"../x", "a/b", `a\b`, "..", "x\ny"} {
		if _, err := InitSecureEnclaveMachine(name); err == nil || !strings.Contains(err.Error(), "machine name") {
			t.Fatalf("%q: want a machine name error, got %v", name, err)
		}
	}
	hp, _ := vault.GetHomePaths()
	if _, err := os.Stat(hp.Root); !os.IsNotExist(err) {
		t.Fatalf("bad name created %s", hp.Root)
	}
}

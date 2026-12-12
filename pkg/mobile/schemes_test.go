package mobile

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

type schemeMachine struct {
	m  *types.MachineInfo
	ck hybrid.ClassicalKey
	pq hybrid.PQKey
}

// newSchemeMachine makes a pq machine of the given classical scheme with
// software keys (what a file/TPM/YubiKey machine would publish).
func newSchemeMachine(t *testing.T, id, kt string, rsaBits int) schemeMachine {
	t.Helper()
	var der []byte
	var ck hybrid.ClassicalKey
	var err error
	if kt == "rsa" {
		priv, err := rsa.GenerateKey(rand.Reader, rsaBits)
		if err != nil {
			t.Fatal(err)
		}
		der, _ = x509.MarshalPKIXPublicKey(&priv.PublicKey)
		ck = hybrid.NewSoftwareRSAKey(priv)
	} else {
		curve := map[string]ecdh.Curve{"p256": ecdh.P256(), "p384": ecdh.P384(), "p521": ecdh.P521(), "x25519": ecdh.X25519()}[kt]
		priv, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, _ = x509.MarshalPKIXPublicKey(priv.PublicKey())
		if ck, err = hybrid.NewSoftwareECKey(kt, priv.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	seed, _ := hybrid.GenerateMLKEMSeed()
	pq, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return schemeMachine{
		m: &types.MachineInfo{ID: id, Hostname: id + "-host", KeyType: kt,
			PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
			Fingerprint: hybrid.Fingerprint(der),
			PQ: &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek),
				Fingerprint: hybrid.Fingerprint(ek), Sealer: "software"}},
		ck: ck, pq: pq,
	}
}

// TestGrantEveryScheme: the phone (which only holds a P-256 key) grants to a
// machine of every classical scheme; the CLI side (core vaultops.Unwrap with
// the machine's software keys) opens each wrap after a push/sync round trip.
// The reverse direction (CLI wraps, phone opens) only exists for the phone's
// own key types (p256, rsa in tests) and is covered by setupOrg.
func TestGrantEveryScheme(t *testing.T) {
	e := setupOrg(t, true)
	cases := []struct {
		id, kt, alg string
		bits        int
	}{
		{"s-rsa2048", "rsa", "rsa-oaep-sha256", 2048},
		{"s-rsa3072", "rsa", "rsa-oaep-sha256", 3072},
		{"s-rsa4096", "rsa", "rsa-oaep-sha256", 4096},
		{"s-p256", "p256", "p256-ecdh", 0},
		{"s-p384", "p384", "p384-ecdh", 0},
		{"s-p521", "p521", "p521-ecdh", 0},
		{"s-x25519", "x25519", "x25519", 0},
	}
	// The machines join through the laptop's clone (as `machine add` would).
	lapDir := e.lap.repoDir(e.lapID)
	lapV := vaultops.Vault{MachinesDir: filepath.Join(lapDir, "machines"),
		WrappedKeysDir: filepath.Join(lapDir, "demo", "wrapped_keys"),
		SecretsDir:     filepath.Join(lapDir, "demo", "secrets"), Project: "demo"}
	ms := map[string]schemeMachine{}
	for _, c := range cases {
		sm := newSchemeMachine(t, c.id, c.kt, c.bits)
		ms[c.id] = sm
		if err := lapV.AddMachine(sm.m); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.lap.Push(e.lapID, "machines of every scheme"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}

	rows := map[string]accessRow{}
	for _, r := range listAccess(t, e.phone, e.phID) {
		rows[r.ID] = r
	}
	for _, c := range cases {
		r := rows[c.id]
		if r.KeyType != c.kt || r.ClassicalAlg != c.alg || !r.CanGrant || r.HasAccess || r.Reason != "" {
			t.Fatalf("%s: access row %+v", c.id, r)
		}
		if err := e.phone.Grant(e.phID, "demo", "default", c.id); err != nil {
			t.Fatalf("grant %s: %v", c.id, err)
		}
	}
	if err := e.phone.Push(e.phID, "grant every scheme"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	mk, _, err := e.lap.masterKey(e.lapID, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		w := readWrapV2(t, filepath.Join(lapV.WrappedKeysDir, "default", c.id+".json"))
		if w.Classical.Alg != c.alg {
			t.Fatalf("%s: wrap alg %q", c.id, w.Classical.Alg)
		}
		got, err := lapV.Unwrap("default", c.id, ms[c.id].ck, ms[c.id].pq)
		if err != nil || !bytes.Equal(got, mk) {
			t.Fatalf("%s: core unwrap of the phone's grant: %v", c.id, err)
		}
	}
	for _, r := range listAccess(t, e.phone, e.phID) {
		if ms[r.ID].m != nil && (!r.HasAccess || r.WrapScheme != "v2") {
			t.Fatalf("%s after grant: %+v", r.ID, r)
		}
	}
}

func TestListAccessUnknownKeyType(t *testing.T) {
	e := setupOrg(t, true)
	lapDir := e.lap.repoDir(e.lapID)
	sm := newSchemeMachine(t, "future", "p256", 0)
	sm.m.KeyType = "ml-dsa"
	writeJSON(t, filepath.Join(lapDir, "machines", "future.json"), sm.m)
	if err := e.lap.Push(e.lapID, "future machine"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	for _, r := range listAccess(t, e.phone, e.phID) {
		if r.ID == "future" {
			if r.CanGrant || r.ClassicalAlg != "" || r.Reason != `machine future: unknown key_type "ml-dsa"` {
				t.Fatalf("unknown key type row %+v", r)
			}
			if err := e.phone.Grant(e.phID, "demo", "default", "future"); err == nil {
				t.Fatal("grant to unknown key type accepted")
			}
			return
		}
	}
	t.Fatal("future machine not listed")
}

func readWrapV2(t *testing.T, p string) *model.WrappedKeyV2 {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	_, w, err := model.ParseWrapped(b)
	if err != nil || w == nil {
		t.Fatalf("%s: %v", p, err)
	}
	return w
}

// TestGrantClassicalOnly: EC/X25519 machines with no pq block (a YubiKey or
// TPM with only an EC key, no ML-KEM, no local file) are granted by the phone
// in a v1 vault with a classical-only wrap; the core opens it with no PQ key.
// Under policy hybrid they cannot be granted (reason shown).
func TestGrantClassicalOnly(t *testing.T) {
	e := setupOrg(t, true)
	lapDir := e.lap.repoDir(e.lapID)
	lapV := vaultops.Vault{MachinesDir: filepath.Join(lapDir, "machines"),
		WrappedKeysDir: filepath.Join(lapDir, "demo", "wrapped_keys"),
		SecretsDir:     filepath.Join(lapDir, "demo", "secrets"), Project: "demo"}
	kts := []string{"p256", "p384", "p521", "x25519"}
	ms := map[string]schemeMachine{}
	for _, kt := range kts {
		sm := newSchemeMachine(t, "c-"+kt, kt, 0)
		sm.m.PQ = nil
		ms[sm.m.ID] = sm
		if err := lapV.AddMachine(sm.m); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.lap.Push(e.lapID, "classical-only machines"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	for _, r := range listAccess(t, e.phone, e.phID) {
		if sm, ok := ms[r.ID]; ok {
			if !r.CanGrant || r.HasPQ || r.KeyType != sm.m.KeyType || r.Reason != "" {
				t.Fatalf("%s before grant: %+v", r.ID, r)
			}
			if err := e.phone.Grant(e.phID, "demo", "default", r.ID); err != nil {
				t.Fatalf("grant %s: %v", r.ID, err)
			}
		}
	}
	for _, r := range listAccess(t, e.phone, e.phID) {
		if _, ok := ms[r.ID]; ok && (!r.HasAccess || r.WrapScheme != "classical" || r.CanRewrap) {
			t.Fatalf("%s after grant: %+v", r.ID, r)
		}
	}
	if err := e.phone.Push(e.phID, "grant classical"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	mk, _, err := e.lap.masterKey(e.lapID, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	for id, sm := range ms {
		got, err := lapV.Unwrap("default", id, sm.ck, nil)
		if err != nil || !bytes.Equal(got, mk) {
			t.Fatalf("%s: core unwrap of classical grant: %v", id, err)
		}
	}

	// policy hybrid: a new classical-only machine cannot be granted
	late := newSchemeMachine(t, "c-late", "p384", 0)
	late.m.PQ = nil
	if err := lapV.AddMachine(late.m); err != nil {
		t.Fatal(err)
	}
	if err := model.SavePolicy(lapDir, model.Policy{MinScheme: "hybrid"}); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "policy hybrid"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	for _, r := range listAccess(t, e.phone, e.phID) {
		if r.ID == "c-late" && (r.CanGrant || r.Reason != "machine c-late needs `pqvolt machine upgrade` (vault policy: hybrid)") {
			t.Fatalf("c-late under hybrid: %+v", r)
		}
		if r.ID == "c-p256" && (!r.HasAccess || r.WrapScheme != "classical") {
			t.Fatalf("existing classical grant under hybrid: %+v", r)
		}
	}
	if err := e.phone.Grant(e.phID, "demo", "default", "c-late"); err == nil {
		t.Fatal("classical grant under hybrid accepted")
	}
}

// TestUnlockClassicalWrap: a classical-only wrap for the phone (a pq machine)
// in a hybrid (marker) vault is refused since rc2 item 25 B (it was opened
// before, ignoring the PQ key); the error names the machine and the fix.
func TestUnlockClassicalWrap(t *testing.T) {
	e := setupOrg(t, true)
	mk, _, err := e.phone.masterKey(e.phID, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	der, _ := e.phoneI.ck.(p256Key).PublicDER()
	s, err := hybrid.WrapClassical(hybrid.Recipient{KeyType: "p256", ClassicalPub: der},
		hybrid.Context{MachineID: e.phoneI.id, Project: "demo", Environment: "staging"}, mk)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	w := &model.WrappedKeyV2{Version: 2, Scheme: model.SchemeClassical, MachineID: e.phoneI.id,
		Classical: model.AlgCT{Alg: s.ClassicalAlg, PublicKeyFingerprint: hybrid.Fingerprint(der), CT: b64(s.ClassicalCT)},
		Nonce:     b64(s.Nonce), WrappedKey: b64(s.Ciphertext), GrantedBy: "test"}
	p := filepath.Join(e.phone.repoDir(e.phID), "demo", "wrapped_keys", "staging", e.phoneI.id+".json")
	os.MkdirAll(filepath.Dir(p), 0o755)
	writeJSON(t, p, w)
	err = e.phone.Unlock(e.phID, "demo", "staging", e.phoneI.id, e.phoneI.ck, e.phoneI.s, e.phoneI.blob)
	if !errors.Is(err, vaultops.ErrNonHybridWrap) || !strings.Contains(err.Error(), "machine "+e.phoneI.id) ||
		!strings.Contains(err.Error(), "Re-wrap") || strings.Contains(err.Error(), "machine upgrade") {
		t.Fatalf("unlock classical: %v", err)
	}
	if _, _, err := e.phone.masterKey(e.phID, "demo", "staging"); err == nil {
		t.Fatal("staging unlocked from a refused classical wrap")
	}
}

// TestMachinesWithSealedSeedField: machines carrying pq.sealed_seed (item
// 20G, published by desktop machines) are listed and granted normally; the
// phone never needs or touches the field.
func TestMachinesWithSealedSeedField(t *testing.T) {
	e := setupOrg(t, true)
	lapDir := e.lap.repoDir(e.lapID)
	lapV := vaultops.Vault{MachinesDir: filepath.Join(lapDir, "machines"),
		WrappedKeysDir: filepath.Join(lapDir, "demo", "wrapped_keys"),
		SecretsDir:     filepath.Join(lapDir, "demo", "secrets"), Project: "demo"}
	sm := newSchemeMachine(t, "yubi-pc", "p384", 0)
	sm.m.PQ.Sealer = "fido2"
	sm.m.PQ.SealedSeed = &types.SealedSeed{V: 1, Sealer: "fido2", Blob: base64.StdEncoding.EncodeToString([]byte("NVPQ2-opaque"))}
	if err := lapV.AddMachine(sm.m); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "yubikey machine"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	s, err := e.phone.ListMachines(e.phID)
	if err != nil || !strings.Contains(s, `"yubi-pc"`) {
		t.Fatalf("ListMachines: %v %s", err, s)
	}
	found := false
	for _, r := range listAccess(t, e.phone, e.phID) {
		if r.ID == "yubi-pc" {
			found = true
			if !r.CanGrant || !r.HasPQ {
				t.Fatalf("row %+v", r)
			}
		}
	}
	if !found {
		t.Fatal("not listed")
	}
	if err := e.phone.Grant(e.phID, "demo", "default", "yubi-pc"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "grant"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	mk, _, _ := e.lap.masterKey(e.lapID, "demo", "default")
	if got, err := lapV.Unwrap("default", "yubi-pc", sm.ck, sm.pq); err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("unwrap: %v", err)
	}
	// the phone's grant left the published sealed seed untouched
	b, _ := os.ReadFile(filepath.Join(lapV.MachinesDir, "yubi-pc.json"))
	if !strings.Contains(string(b), `"sealed_seed"`) {
		t.Fatal("sealed_seed lost")
	}
}

package mobile

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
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

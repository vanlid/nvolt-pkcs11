package members

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"testing"
	"time"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/machineid"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
	"github.com/iluxav/nvolt/pkg/types"
)

// testMachine is a software machine (classical + ML-KEM) with a signing key.
type testMachine struct {
	m    *types.MachineInfo
	ck   hybrid.ClassicalKey
	pq   hybrid.PQKey
	seed []byte
	key  *sign.PrivateKey
}

func newPQ(t *testing.T, m *types.MachineInfo) hybrid.PQKey {
	t.Helper()
	seed, err := hybrid.GenerateMLKEMSeed()
	if err != nil {
		t.Fatal(err)
	}
	pq, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	m.PQ = &types.PQInfo{Alg: AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek), Fingerprint: hybrid.Fingerprint(ek), Sealer: "software"}
	return pq
}

func newMachine(t *testing.T, name, kt string) *testMachine {
	t.Helper()
	var der []byte
	var ck hybrid.ClassicalKey
	switch kt {
	case "rsa":
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		der, _ = x509.MarshalPKIXPublicKey(&priv.PublicKey)
		ck = hybrid.NewSoftwareRSAKey(priv)
		kt = ""
	default:
		priv, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, _ = x509.MarshalPKIXPublicKey(priv.PublicKey())
		ck = hybrid.NewSoftwareP256Key(priv)
		kt = "p256"
	}
	fp := hybrid.Fingerprint(der)
	m := &types.MachineInfo{
		ID:          machineid.Generate(name, "host", fp),
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		Fingerprint: fp, Hostname: "host", Description: "Machine: " + name,
		CreatedAt: time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC), KeyType: kt,
	}
	tm := &testMachine{m: m, ck: ck, pq: newPQ(t, m)}
	tm.setSigning(t)
	return tm
}

func (tm *testMachine) setSigning(t *testing.T) {
	t.Helper()
	seed, err := sign.GenerateSeed()
	if err != nil {
		t.Fatal(err)
	}
	si, err := NewSigningInfo(tm.m, seed)
	if err != nil {
		t.Fatal(err)
	}
	tm.m.Signing = si
	tm.seed = seed
	if tm.key, err = sign.NewKeyFromSeed(seed); err != nil {
		t.Fatal(err)
	}
}

// file returns the machine's self-signed machine file for vaultID.
func (tm *testMachine) file(t *testing.T, vaultID string) []byte {
	t.Helper()
	raw, err := MarshalMachine(tm.m)
	if err != nil {
		t.Fatal(err)
	}
	out, err := SignMachineFile(raw, tm.m.ID, tm.key, vaultID)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// signAs signs a machine file at machines/<id>.json as another machine.
func signAs(raw []byte, id string, by *testMachine, vaultID string) ([]byte, error) {
	return signedfile.Sign(raw, signedfile.RoleMember, vaultID, MachinePath(id), by.m.ID, by.key)
}

func vaultIDOf(p sign.PublicKey) string { return sign.VaultID(p) }

func testVaultID(t *testing.T) string {
	t.Helper()
	k, err := sign.NewKeyFromSeed(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	return sign.VaultID(k.Public())
}

//go:build pkcs11

package keyprovider

import (
	"bytes"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/keytype"
	"github.com/iluxav/nvolt/pkg/types"
)

// SoftHSM end-to-end tests of the PKCS#11 key provider for every key type
// (rc2 items 19-20): EnrollKey picks the scheme from the key on the token,
// LoadClassicalKey unwraps hybrid and classical-only wraps with it.
//
// Like TestPushPullThroughPKCS11Machine, each case runs in a fresh child
// process (SoftHSM's global state does not survive many C_Initialize/
// C_Finalize cycles in one process); the parent provisions the token and
// creates the keys once.

var tokenKeyCases = []struct {
	name, kt string
	id       byte
	bits     int
}{
	{"p256", "p256", 0x31, 256},
	{"p384", "p384", 0x32, 384},
	{"rsa3072", "rsa", 0x33, 3072},
	{"rsa4096", "rsa", 0x34, 4096},
}

func TestTokenKeyTypesEndToEnd(t *testing.T) {
	if c := os.Getenv("NVOLT_TOKENKEY_CHILD"); c != "" {
		tokenKeyChild(t, c)
		if !t.Failed() {
			t.Log("TOKENKEY-CHILD-OK " + c)
		}
		return
	}
	mod := hsmtest.Provision(t)
	m, err := pkcs11.Open(mod)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := m.OpenSessionRW(hsmtest.TokenLabel)
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Login(hsmtest.PIN); err != nil {
		t.Fatal(err)
	}
	for _, c := range tokenKeyCases {
		if cv, ok := pkcs11.CurveByKeyType(c.kt); ok {
			if _, err := sess.GenerateECKeyPair("k-"+c.name, []byte{c.id}, cv, false); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
		} else if _, err := sess.GenerateRSAKeyPair("k-"+c.name, []byte{c.id}, c.bits); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	_ = sess.Close()
	_ = m.Close()

	for _, c := range append([]string{"mismatch", "rsa-only-enroll"}, names()...) {
		t.Run(c, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run", "^TestTokenKeyTypesEndToEnd$", "-test.v")
			cmd.Env = append(os.Environ(), "NVOLT_TOKENKEY_CHILD="+c)
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "TOKENKEY-CHILD-OK "+c) {
				t.Fatalf("child %s: %v\n%s", c, err, out)
			}
		})
	}
}

func names() []string {
	var out []string
	for _, c := range tokenKeyCases {
		out = append(out, c.name)
	}
	return out
}

func uriFor(id byte) string {
	return fmt.Sprintf("pkcs11:token=nvolt-test;id=%%%02x;type=private", id)
}

func tokenKeyChild(t *testing.T, name string) {
	mod := os.Getenv("NVOLT_TEST_PKCS11_MODULE")
	testhome.Set(t, t.TempDir())
	t.Setenv("NVOLT_CONFIG", "")
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	pin := func() (string, error) { return hsmtest.PIN, nil }

	switch name {
	case "rsa-only-enroll":
		// The RSA-only Enroll (machine add/rebind callers) refuses an EC key
		// with the reason.
		if _, _, err := Enroll(mod, uriFor(0x31), "env", pin); err == nil || !strings.Contains(err.Error(), "not RSA") {
			t.Fatalf("Enroll on a P-256 key: %v", err)
		}
		return
	case "mismatch":
		// machine-info says the P-256 key, the URI points at the P-384 key.
		_, k256, err := EnrollKey(mod, uriFor(0x31), "env", pin)
		if err != nil {
			t.Fatal(err)
		}
		src := types.KeySource{Source: "pkcs11", Module: mod, URI: uriFor(0x32), PinMode: "env"}
		saveTokenMachine(t, src, "p256", k256.SPKI)
		if _, _, err := LoadClassicalKey(); err == nil {
			t.Fatal("LoadClassicalKey accepted a token key that is not the machine's")
		}
		return
	}

	var c struct {
		name, kt string
		id       byte
		bits     int
	}
	for _, x := range tokenKeyCases {
		if x.name == name {
			c = x
		}
	}
	src, key, err := EnrollKey(mod, uriFor(c.id), "env", pin)
	if err != nil {
		t.Fatalf("EnrollKey: %v", err)
	}
	if key.KeyType != c.kt || key.Bits != c.bits {
		t.Fatalf("EnrollKey: %+v", key)
	}
	wantScheme, _ := keytype.SchemeFor(c.kt)
	if key.Scheme != wantScheme {
		t.Fatalf("scheme %q, want %q", key.Scheme, wantScheme)
	}
	if kt, bits, ok, _ := keytype.Classify(key.SPKI); kt != c.kt || bits != c.bits || !ok {
		t.Fatalf("SPKI classifies as %s/%d", kt, bits)
	}
	if c.kt == "rsa" && (src.OAEPMode == "" || key.RSA == nil) {
		t.Fatalf("RSA enroll without oaep mode / key: %+v", src)
	}
	if c.kt != "rsa" && src.OAEPMode != "" {
		t.Fatalf("EC enroll set oaep_mode %q", src.OAEPMode)
	}
	saveTokenMachine(t, src, c.kt, key.SPKI)

	if c.kt != "rsa" {
		if _, _, err := LoadDecrypter(); err == nil {
			t.Fatal("LoadDecrypter returned an RSA decrypter for an EC token machine")
		}
	}
	ck, closeFn, err := LoadClassicalKey()
	if err != nil {
		t.Fatalf("LoadClassicalKey: %v", err)
	}
	defer func() { _ = closeFn() }()
	if ck.KeyType() != c.kt {
		t.Fatalf("KeyType %s", ck.KeyType())
	}

	mk := make([]byte, hybrid.MasterKeySize)
	_, _ = rand.Read(mk)
	ctx := hybrid.Context{MachineID: "m-test", Project: "p", Environment: "default"}
	seed, _ := hybrid.GenerateMLKEMSeed()
	pq, ek, _ := hybrid.NewMLKEMKeyFromSeed(seed)
	s, err := hybrid.Wrap(hybrid.Recipient{KeyType: c.kt, ClassicalPub: key.SPKI, PQPub: ek}, ctx, mk)
	if err != nil {
		t.Fatal(err)
	}
	got, err := hybrid.Unwrap(s, ctx, ck, pq)
	if err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("hybrid unwrap on the token: %v", err)
	}
	if c.kt != "rsa" {
		// v1 vault, no ML-KEM: classical-only wrap (item 20F).
		cs, err := hybrid.WrapClassical(hybrid.Recipient{KeyType: c.kt, ClassicalPub: key.SPKI}, ctx, mk)
		if err != nil {
			t.Fatal(err)
		}
		got, err := hybrid.UnwrapClassical(cs, ctx, ck)
		if err != nil || !bytes.Equal(got, mk) {
			t.Fatalf("classical-only unwrap on the token: %v", err)
		}
		if _, err := ck.Recover(make([]byte, 10)); err == nil {
			t.Fatal("short classical ct accepted")
		}
	}
}

func saveTokenMachine(t *testing.T, src types.KeySource, kt string, spki []byte) {
	t.Helper()
	if err := vault.InitializeHomeDirectory(); err != nil {
		t.Fatal(err)
	}
	hp, err := vault.GetHomePaths()
	if err != nil {
		t.Fatal(err)
	}
	mi := &types.MachineInfo{
		ID:          "m-test",
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})),
		Fingerprint: hybrid.Fingerprint(spki),
		Hostname:    "test",
		CreatedAt:   time.Now(),
		KeySource:   &src,
		KeyType:     kt,
	}
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}
}

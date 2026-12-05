//go:build pkcs11

package keyprovider

import (
	"errors"
	"os/exec"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// rc2 item 26: machine forget destroys the machine's key pair (RSA or EC)
// and its seal keys on a SoftHSM token, and nothing else.

// tokenSPKI reads the public key (SPKI DER) of the key with id on the token.
func tokenSPKI(t *testing.T, mod, token string, id []byte) []byte {
	t.Helper()
	m, err := pkcs11.Open(mod)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	sess, err := m.OpenSession(token)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if err := sess.Login(hsmtest.PIN); err != nil {
		t.Fatal(err)
	}
	spki, err := tokenKeySPKI(sess, token, id)
	if err != nil || len(spki) == 0 {
		t.Fatalf("tokenKeySPKI %x: %v (%d bytes)", id, err, len(spki))
	}
	return spki
}

// tokenObjects lists the token's objects with pkcs11-tool (after login).
func tokenObjects(t *testing.T, mod, token string) string {
	t.Helper()
	out, err := exec.Command("pkcs11-tool", "--module", mod, "--token-label", token,
		"--login", "--pin", hsmtest.PIN, "--list-objects").CombinedOutput()
	if err != nil {
		t.Fatalf("pkcs11-tool --list-objects: %v\n%s", err, out)
	}
	return string(out)
}

// countID counts the objects with CKA_ID idHex in a pkcs11-tool listing.
func countID(listing, idHex string) int {
	n := 0
	for _, line := range strings.Split(listing, "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "ID:" && f[1] == idHex {
			n++
		}
	}
	return n
}

func TestForgetTokenObjectsSoftHSM(t *testing.T) {
	mod := hsmtest.Provision(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	tok := hsmtest.TokenLabel
	// An EC P-256 key pair (id 03) next to the fixture RSA keys 01 and 02.
	if out, err := exec.Command("pkcs11-tool", "--module", mod, "--token-label", tok, "--login", "--pin", hsmtest.PIN,
		"--keypairgen", "--key-type", "EC:prime256v1", "--label", "ec-forget", "--id", "03").CombinedOutput(); err != nil {
		t.Fatalf("EC keypairgen: %v\n%s", err, out)
	}
	src := types.KeySource{Source: sourcePKCS11, Module: mod, URI: "pkcs11:token=" + tok + ";id=%01;type=private", PinMode: "env"}
	const id = "m-forget"
	cur, old := SealKeyLabels(id)
	// A seal key and its rotation copy (<label>.old), plus another machine's.
	withSealer(t, &src, id, func(s seal.Sealer) {
		if _, err := seal.SealSeed(s, pkcs11TestSeed); err != nil {
			t.Fatal(err)
		}
	})
	if err := BeginTPMSealKeyRotation(&src, id); err != nil {
		t.Fatal(err)
	}
	withSealer(t, &src, id, func(s seal.Sealer) {
		if _, err := seal.SealSeed(s, pkcs11TestSeed); err != nil {
			t.Fatal(err)
		}
	})
	withSealer(t, &src, "m-other", func(s seal.Sealer) {
		if _, err := seal.SealSeed(s, pkcs11TestSeed); err != nil {
			t.Fatal(err)
		}
	})
	otherSeal, _ := SealKeyLabels("m-other")
	for _, l := range []string{cur, old, otherSeal} {
		if n := countSecretKeys(t, mod, tok, l); n != 1 {
			t.Fatalf("setup: %d seal keys %q", n, l)
		}
	}
	rsaSPKI := tokenSPKI(t, mod, tok, []byte{0x01})
	weakSPKI := tokenSPKI(t, mod, tok, []byte{0x02})
	ecSPKI := tokenSPKI(t, mod, tok, []byte{0x03})

	// Another public key for id 01: refused, nothing destroyed.
	_, err := ForgetTokenObjects(TokenForget{Src: src, KeyID: []byte{0x01}, KeySPKI: weakSPKI, SealLabels: []string{cur}})
	if err == nil || !strings.Contains(err.Error(), "not this machine's key") {
		t.Fatalf("mismatched public key: want refusal, got %v", err)
	}
	if l := tokenObjects(t, mod, tok); countID(l, "01") != 2 || countSecretKeys(t, mod, tok, cur) != 1 {
		t.Fatalf("refusal destroyed something:\n%s", l)
	}

	res, err := ForgetTokenObjects(TokenForget{Src: src, KeyID: []byte{0x01}, KeySPKI: rsaSPKI, SealLabels: []string{cur, old}})
	if err != nil {
		t.Fatalf("ForgetTokenObjects: %v", err)
	}
	if res.KeyObjects != 2 || len(res.SealKeys) != 2 || res.KeyMissing {
		t.Fatalf("result %+v", res)
	}
	l := tokenObjects(t, mod, tok)
	if countID(l, "01") != 0 {
		t.Fatalf("RSA key 01 still on the token:\n%s", l)
	}
	if countID(l, "02") != 2 || countID(l, "03") != 2 {
		t.Fatalf("other keys were touched:\n%s", l)
	}
	if countSecretKeys(t, mod, tok, cur) != 0 || countSecretKeys(t, mod, tok, old) != 0 {
		t.Fatal("seal keys still on the token")
	}
	if countSecretKeys(t, mod, tok, otherSeal) != 1 {
		t.Fatal("another machine's seal key was destroyed")
	}

	// EC key pair by id; the seal keys are already gone (reported absent).
	res, err = ForgetTokenObjects(TokenForget{Src: src, KeyID: []byte{0x03}, KeySPKI: ecSPKI, SealLabels: []string{cur}})
	if err != nil || res.KeyObjects != 2 || len(res.SealAbsent) != 1 {
		t.Fatalf("EC forget: %+v, %v", res, err)
	}
	if l := tokenObjects(t, mod, tok); countID(l, "03") != 0 || countID(l, "02") != 2 {
		t.Fatalf("after EC forget:\n%s", l)
	}

	// Again: nothing left, reported missing, no error.
	res, err = ForgetTokenObjects(TokenForget{Src: src, KeyID: []byte{0x03}, KeySPKI: ecSPKI})
	if err != nil || !res.KeyMissing || res.KeyObjects != 0 {
		t.Fatalf("second forget: %+v, %v", res, err)
	}
}

// A PIV token (YubiKey, OpenSC) is refused before the module is opened.
func TestForgetTokenObjectsPIVUntouched(t *testing.T) {
	for _, src := range []types.KeySource{
		{Source: sourcePKCS11, Module: "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so", URI: "pkcs11:token=PIV_II;id=%01", PinMode: "env"},
		{Source: sourcePKCS11, Module: "/opt/does-not-exist/libykcs11.so", URI: "pkcs11:token=YubiKey%20PIV%20%2312345;id=%03", PinMode: "env"},
		{Source: sourcePKCS11, Module: "/opt/does-not-exist/p11-kit-proxy.so", URI: "pkcs11:token=YubiKey%20PIV;id=%03", PinMode: "env"},
	} {
		_, err := ForgetTokenObjects(TokenForget{Src: src, KeyID: []byte{1}, KeySPKI: []byte{1}, SealLabels: []string{"x"}})
		if !errors.Is(err, ErrPIVUntouched) {
			t.Fatalf("%s: want ErrPIVUntouched, got %v", src.Module, err)
		}
	}
}

package vault

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"strings"
	"testing"
)

// ecDecrypter is a crypto.Decrypter whose public key is not RSA.
type ecDecrypter struct{ k *ecdsa.PrivateKey }

func (d ecDecrypter) Public() crypto.PublicKey { return &d.k.PublicKey }
func (d ecDecrypter) Decrypt(io.Reader, []byte, crypto.DecrypterOpts) ([]byte, error) {
	panic("must not be called")
}

// rc2 item 25 F: decrypterKey.KeyType reflects the real key (was "rsa").
func TestDecrypterKeyType(t *testing.T) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if kt := ClassicalKeyFromDecrypter(rk).KeyType(); kt != "rsa" {
		t.Fatalf("rsa decrypter: %q", kt)
	}
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ck := ClassicalKeyFromDecrypter(ecDecrypter{ek})
	if kt := ck.KeyType(); kt == "rsa" || !strings.Contains(kt, "unsupported") {
		t.Fatalf("ec decrypter reported %q", kt)
	}
	if _, err := ck.Recover(make([]byte, 256)); err == nil {
		t.Fatal("non-RSA decrypter recovered an RSA share")
	}
}

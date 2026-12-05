package sshkey

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/keytype"
)

// PKCS8 is the canonical private key material (software sealer input): the
// same key gives the same bytes whatever the file encoding or passphrase.
func TestPKCS8IsCanonical(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	e256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	for name, key := range map[string]any{"ed25519": ed, "rsa": r, "p256": e256, "p384": e384} {
		t.Run(name, func(t *testing.T) {
			a, err := Parse(openssh(t, key, ""), nil)
			if err != nil {
				t.Fatal(err)
			}
			b, err := Parse(openssh(t, key, "pw"), fixedPass("pw"))
			if err != nil {
				t.Fatal(err)
			}
			pa, err := a.PKCS8()
			if err != nil {
				t.Fatal(err)
			}
			pb, _ := b.PKCS8()
			if !bytes.Equal(pa, pb) {
				t.Fatal("PKCS8 differs between plain and passphrase-protected encodings of one key")
			}
			// Legacy PEM encodings of the same key too (not for ed25519).
			if name != "ed25519" {
				der, err := x509.MarshalPKCS8PrivateKey(key)
				if err != nil {
					t.Fatal(err)
				}
				c, err := Parse(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil)
				if err != nil {
					t.Fatal(err)
				}
				pc, _ := c.PKCS8()
				if !bytes.Equal(pa, pc) {
					t.Fatal("PKCS8 differs between OpenSSH and PKCS#8 PEM encodings")
				}
			}
			parsed, err := x509.ParsePKCS8PrivateKey(pa)
			if err != nil {
				t.Fatalf("PKCS8 does not parse: %v", err)
			}
			switch a.KeyType {
			case keytype.RSA:
				if _, ok := parsed.(*rsa.PrivateKey); !ok {
					t.Fatalf("got %T", parsed)
				}
			case keytype.X25519:
				x, ok := parsed.(*ecdh.PrivateKey)
				if !ok || x.Curve() != ecdh.X25519() {
					t.Fatalf("got %T", parsed)
				}
			default:
				if _, ok := parsed.(*ecdsa.PrivateKey); !ok {
					t.Fatalf("got %T", parsed)
				}
			}
		})
	}
}

func TestPrivateAccessors(t *testing.T) {
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	k, err := Parse(openssh(t, r, ""), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := k.RSA(); got == nil || got.N.Cmp(r.N) != 0 {
		t.Fatal("RSA() does not return the key")
	}
	if k.EC() != nil {
		t.Fatal("EC() on an RSA key")
	}
	e, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	k, err = Parse(openssh(t, e, ""), nil)
	if err != nil {
		t.Fatal(err)
	}
	ek, _ := e.ECDH()
	if got := k.EC(); got == nil || !bytes.Equal(got.Bytes(), ek.Bytes()) || got.Curve() != ecdh.P384() {
		t.Fatal("EC() does not return the scalar")
	}
	if k.RSA() != nil {
		t.Fatal("RSA() on an EC key")
	}
	if !IsOpenSSH(openssh(t, e, "")) {
		t.Fatal("IsOpenSSH false for an OpenSSH key")
	}
	der, _ := x509.MarshalPKCS8PrivateKey(e)
	if IsOpenSSH(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})) || IsOpenSSH([]byte("junk")) {
		t.Fatal("IsOpenSSH true for a PEM key / junk")
	}
}

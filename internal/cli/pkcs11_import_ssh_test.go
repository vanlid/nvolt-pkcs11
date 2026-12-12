//go:build pkcs11 || tpm_static

package cli

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/internal/sshtest"
	"github.com/iluxav/nvolt/pkg/core/sshkey"
)

// Refusals happen before any token is opened (and an ed25519 or sk-* key
// before any passphrase prompt); the key file is never touched.
func TestPKCS11ImportSSHRefusals(t *testing.T) {
	freshHome(t)
	dir := t.TempDir()
	edPath, _ := sshtest.Write(t, dir, "id_ed25519", sshtest.Ed25519, "pw")
	cases := []struct{ path, frag string }{
		{edPath, "hardware tokens cannot hold it as an ECDH key"},
		{sshtest.Blob(t, dir, "sk", sshkey.TypeSKEd25519), "fido2 sealer"},
		{sshtest.Blob(t, dir, "skec", sshkey.TypeSKECDSA), "sign-only"},
		{sshtest.Blob(t, dir, "dsa", sshkey.TypeDSA), "DSA"},
	}
	answerPassphrase(t) // any prompt fails the case
	for _, tc := range cases {
		before := sshtest.Snapshot(t, tc.path)
		err := runPKCS11Import("/nonexistent/module.so", "tok", "", "", tc.path, "none")
		if err == nil || !strings.Contains(err.Error(), tc.frag) {
			t.Fatalf("%s: %v", tc.path, err)
		}
		sshtest.AssertUntouched(t, tc.path, before)
	}
	// RSA bigger than tokens hold.
	big := filepath.Join(dir, "rsa8k")
	k, err := rsa.GenerateKey(rand.Reader, 4608)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(big, sshtest.Marshal(t, k, ""), 0o600)
	if err := runPKCS11Import("/nonexistent/module.so", "tok", "", "", big, "none"); err == nil || !strings.Contains(err.Error(), "2048-4096") {
		t.Fatalf("RSA-4608: %v", err)
	}
	// The same refusal for an RSA PEM file (parity with OpenSSH).
	bigPEM := filepath.Join(dir, "rsa8k.pem")
	pemBytes, err := nvcrypto.EncodePrivateKeyPEM(k)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(bigPEM, pemBytes, 0o600)
	if err := runPKCS11Import("/nonexistent/module.so", "tok", "", "", bigPEM, "none"); err == nil || !strings.Contains(err.Error(), "2048-4096") {
		t.Fatalf("RSA-4608 PEM: %v", err)
	}
}

// SoftHSM: OpenSSH keys (ssh-rsa, nistp256, nistp384; one passphrase-
// protected) imported with `pkcs11 import --privkey`, then used on the token:
// RSA-OAEP decrypt, ECDH (pkcs11-tool --derive) equal to Go's. The key files
// stay byte-for-byte, mode and mtime the same.
func TestPKCS11ImportSSHKeysSoftHSM(t *testing.T) {
	mod := hsmtest.Provision(t)
	freshHome(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	dir := t.TempDir()
	for _, tc := range []struct {
		kind, pass, id string
	}{
		{sshtest.RSA2048, "", "0a"},
		{sshtest.P256, "", "0b"},
		{sshtest.P384, "s3cret", "0c"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			p, key := sshtest.Write(t, dir, "id_"+tc.kind, tc.kind, tc.pass)
			before := sshtest.Snapshot(t, p)
			answerPassphrase(t, tc.pass)
			out, err := captureStdout(func() error {
				return runPKCS11Import(mod, hsmtest.TokenLabel, "ssh-"+tc.kind, tc.id, p, "env")
			})
			if err != nil {
				t.Fatalf("import: %v\n%s", err, out)
			}
			if !strings.Contains(out, "same key is now used for SSH and the vault") || !strings.Contains(out, "COPY of the private key") || !strings.Contains(out, "was not changed") {
				t.Fatalf("missing note:\n%s", out)
			}
			sshtest.AssertUntouched(t, p, before)
			switch k := key.(type) {
			case *rsa.PrivateKey:
				useRSAOnToken(t, mod, tc.id, k)
			case *ecdsa.PrivateKey:
				ek, _ := k.ECDH()
				useECDHOnToken(t, mod, tc.id, ek, dir)
			}
		})
	}
}

func useRSAOnToken(t *testing.T, mod, idHex string, k *rsa.PrivateKey) {
	t.Helper()
	m, err := pkcs11.Open(mod)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	s, err := m.OpenSession(hsmtest.TokenLabel)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.Login(hsmtest.PIN); err != nil {
		t.Fatal(err)
	}
	id := []byte{hexByte(t, idHex)}
	obj, err := s.FindRSAPrivateKey(id)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("vault master key")
	ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	// SoftHSM has no native OAEP-SHA256: use the raw-RSA path nvolt falls
	// back to (oaep_mode raw) and unpad in Go, as the provider does.
	pt, err := s.DecryptOAEPSHA256(obj, ct)
	if err != nil {
		em, rerr := s.DecryptRawRSA(obj, ct)
		if rerr != nil {
			t.Fatalf("token decrypt: native %v, raw %v", err, rerr)
		}
		pt, err = nvcrypto.UnpadOAEPSHA256(em, k.Size())
	}
	if err != nil || !bytes.Equal(pt, msg) {
		t.Fatalf("token OAEP decrypt: %v", err)
	}
}

// useECDHOnToken derives ECDH on the token with pkcs11-tool (an independent
// PKCS#11 client) and compares it with Go's result.
func useECDHOnToken(t *testing.T, mod, idHex string, k *ecdh.PrivateKey, dir string) {
	t.Helper()
	peer, _ := k.Curve().GenerateKey(rand.Reader)
	spki, err := x509.MarshalPKIXPublicKey(peer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(dir, "peer-"+idHex+".der")
	outFile := filepath.Join(dir, "z-"+idHex+".bin")
	os.WriteFile(in, spki, 0o600)
	cmd := exec.Command("pkcs11-tool", "--module", mod, "--token-label", hsmtest.TokenLabel,
		"--login", "--pin", hsmtest.PIN, "--derive", "-m", "ECDH1-DERIVE", "--id", idHex,
		"--input-file", in, "--output-file", outFile)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("pkcs11-tool --derive: %v\n%s", err, out)
	}
	got, _ := os.ReadFile(outFile)
	want, _ := peer.ECDH(k.PublicKey())
	if !bytes.Equal(got, want) {
		t.Fatalf("token ECDH %x != Go %x", got, want)
	}
}

func hexByte(t *testing.T, s string) byte {
	t.Helper()
	var b byte
	for _, c := range s {
		b <<= 4
		switch {
		case c >= '0' && c <= '9':
			b |= byte(c - '0')
		case c >= 'a' && c <= 'f':
			b |= byte(c-'a') + 10
		}
	}
	return b
}

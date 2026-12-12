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
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/keytype"
)

func openssh(t *testing.T, key any, pass string) []byte {
	t.Helper()
	var blk *pem.Block
	var err error
	if pass == "" {
		blk, err = ssh.MarshalPrivateKey(key, "me@test")
	} else {
		blk, err = ssh.MarshalPrivateKeyWithPassphrase(key, "me@test", []byte(pass))
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(blk)
}

func fixedPass(p string) PassphraseFunc {
	return func() ([]byte, error) { return []byte(p), nil }
}

// roundTrip proves the imported key works as a machine key: wrap to the SPKI
// and key type it reports, open with its Classical key.
func roundTrip(t *testing.T, k *Key) {
	t.Helper()
	seed, _ := hybrid.GenerateMLKEMSeed()
	pq, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	kt, _, ok, reason := keytype.Classify(k.SPKI)
	if !ok || kt != k.KeyType {
		t.Fatalf("SPKI classifies as %q ok=%v %s, key says %q", kt, ok, reason, k.KeyType)
	}
	mk := make([]byte, 32)
	rand.Read(mk)
	ctx := hybrid.Context{MachineID: "m", Project: "p", Environment: "e"}
	s, err := hybrid.Wrap(hybrid.Recipient{KeyType: k.KeyType, ClassicalPub: k.SPKI, PQPub: ek}, ctx, mk)
	if err != nil {
		t.Fatal(err)
	}
	got, err := hybrid.Unwrap(s, ctx, k.Classical, pq)
	if err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("round trip: %v", err)
	}
}

func TestParseEachType(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	r2048, _ := rsa.GenerateKey(rand.Reader, 2048)
	r3072, _ := rsa.GenerateKey(rand.Reader, 3072)
	e256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	e521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	for _, tc := range []struct {
		name        string
		key         any
		sshType, kt string
		bits        int
	}{
		{"ed25519", ed, TypeEd25519, keytype.X25519, 256},
		{"rsa2048", r2048, TypeRSA, keytype.RSA, 2048},
		{"rsa3072", r3072, TypeRSA, keytype.RSA, 3072},
		{"p256", e256, TypeECDSA256, keytype.P256, 256},
		{"p384", e384, TypeECDSA384, keytype.P384, 384},
		{"p521", e521, TypeECDSA521, keytype.P521, 521},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, pass := range []string{"", "correct horse"} {
				data := openssh(t, tc.key, pass)
				if typ, err := PeekType(data); err != nil || typ != tc.sshType {
					t.Fatalf("PeekType %q %v", typ, err)
				}
				var called bool
				k, err := Parse(data, func() ([]byte, error) { called = true; return []byte(pass), nil })
				if err != nil {
					t.Fatalf("pass=%q: %v", pass, err)
				}
				if called != (pass != "") {
					t.Fatalf("passphrase callback called=%v for pass=%q", called, pass)
				}
				if k.SSHType != tc.sshType || k.KeyType != tc.kt || k.Bits != tc.bits {
					t.Fatalf("got %+v", k)
				}
				roundTrip(t, k)
				if pass != "" {
					if _, err := Parse(data, nil); !errors.Is(err, ErrPassphraseRequired) {
						t.Fatalf("no callback: %v", err)
					}
					if _, err := Parse(data, fixedPass("wrong")); !errors.Is(err, ErrWrongPassphrase) {
						t.Fatalf("wrong passphrase: %v", err)
					}
					boom := errors.New("cancelled")
					if _, err := Parse(data, func() ([]byte, error) { return nil, boom }); !errors.Is(err, boom) {
						t.Fatalf("callback error: %v", err)
					}
				}
			}
		})
	}
}

func TestLegacyPEM(t *testing.T) {
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	e, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ecDER, _ := x509.MarshalECPrivateKey(e)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	edDER, _ := x509.MarshalPKCS8PrivateKey(ed)
	for name, tc := range map[string]struct {
		blk *pem.Block
		kt  string
	}{
		"pkcs1":         {&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(r)}, keytype.RSA},
		"sec1":          {&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}, keytype.P384},
		"pkcs8-ed25519": {&pem.Block{Type: "PRIVATE KEY", Bytes: edDER}, keytype.X25519},
	} {
		k, err := Parse(pem.EncodeToMemory(tc.blk), nil)
		if err != nil || k.KeyType != tc.kt {
			t.Fatalf("%s: %+v %v", name, k, err)
		}
		roundTrip(t, k)
	}
	// encrypted legacy PEM (Proc-Type: 4,ENCRYPTED)
	//lint:ignore SA1019 legacy format under test
	blk, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(r), []byte("pw"), x509.PEMCipherAES256) //nolint:staticcheck
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(blk)
	if _, err := Parse(data, nil); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("encrypted PEM without callback: %v", err)
	}
	k, err := Parse(data, fixedPass("pw"))
	if err != nil || k.KeyType != keytype.RSA {
		t.Fatalf("encrypted PEM: %v", err)
	}
}

func TestSmallRSARefused(t *testing.T) {
	r, _ := rsa.GenerateKey(rand.Reader, 1024)
	_, err := Parse(openssh(t, r, ""), nil)
	var ue *UnsupportedError
	if !errors.As(err, &ue) || ue.SSHType != TypeRSA || !strings.Contains(err.Error(), "RSA-1024") {
		t.Fatalf("want RSA-1024 refusal, got %v", err)
	}
}

// opensshBlob builds an unencrypted openssh-key-v1 container whose public key
// has the given type (x/crypto cannot marshal sk or DSA keys).
func opensshBlob(keyType string) []byte {
	str := func(b []byte) []byte {
		out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
		return append(out, b...)
	}
	pub := append(str([]byte(keyType)), str(make([]byte, 32))...)
	priv := binary.BigEndian.AppendUint32(nil, 7)
	priv = binary.BigEndian.AppendUint32(priv, 7)
	priv = append(priv, str([]byte(keyType))...)
	var b []byte
	b = append(b, opensshMagic...)
	b = append(b, str([]byte("none"))...)
	b = append(b, str([]byte("none"))...)
	b = append(b, str(nil)...)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = append(b, str(pub)...)
	b = append(b, str(priv)...)
	return pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: b})
}

func TestRefusedTypes(t *testing.T) {
	for typ, frag := range map[string]string{
		TypeSKEd25519:         "FIDO2 security keys are sign-only",
		TypeSKECDSA:           "use the fido2 sealer",
		TypeDSA:               "DSA keys are obsolete",
		"ssh-foo@example.com": "unknown SSH key type",
	} {
		_, err := Parse(opensshBlob(typ), func() ([]byte, error) { t.Fatal("passphrase asked for a refused key"); return nil, nil })
		var ue *UnsupportedError
		if !errors.As(err, &ue) || ue.SSHType != typ || !strings.Contains(err.Error(), frag) {
			t.Fatalf("%s: %v", typ, err)
		}
	}
}

func TestGarbageAndTruncated(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	good := openssh(t, ed, "")
	blk, _ := pem.Decode(good)
	for name, data := range map[string][]byte{
		"empty":     nil,
		"garbage":   []byte("not a key"),
		"pubkey":    []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA me"),
		"bad-magic": pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: []byte("openssh-key-v0\x00xxxx")}),
		"trunc-hdr": pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: blk.Bytes[:20]}),
		"trunc-key": pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: blk.Bytes[:len(blk.Bytes)/2]}),
		"cert":      pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}}),
	} {
		if k, err := Parse(data, nil); err == nil {
			t.Fatalf("%s: accepted %+v", name, k)
		}
	}
}

// --- ed25519 -> X25519 conversion ------------------------------------------

var p25519, _ = new(big.Int).SetString("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed", 16)

func leToInt(b []byte) *big.Int {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(r)
}

func intToLE(x *big.Int) []byte {
	be := x.FillBytes(make([]byte, 32))
	for i, j := 0, 31; i < j; i, j = i+1, j-1 {
		be[i], be[j] = be[j], be[i]
	}
	return be
}

// bigMap is an independent big.Int implementation of u = (1+y)/(1-y) mod p.
func bigMap(pub []byte) []byte {
	yb := append([]byte{}, pub...)
	yb[31] &= 0x7f
	y := leToInt(yb)
	num := new(big.Int).Add(big.NewInt(1), y)
	den := new(big.Int).Sub(big.NewInt(1), y)
	den.Mod(den, p25519)
	den.ModInverse(den, p25519)
	u := num.Mul(num, den)
	u.Mod(u, p25519)
	return intToLE(u)
}

// bigInverse maps u back to the Edwards y = (u-1)/(u+1) mod p.
func bigInverse(u []byte) []byte {
	x := leToInt(u)
	num := new(big.Int).Sub(x, big.NewInt(1))
	num.Mod(num, p25519)
	den := new(big.Int).Add(x, big.NewInt(1))
	den.ModInverse(den, p25519)
	y := num.Mul(num, den)
	y.Mod(y, p25519)
	return intToLE(y)
}

func TestEd25519ConversionBothDirections(t *testing.T) {
	// RFC 8032 section 7.1 test 1 key plus random keys.
	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	keys := []ed25519.PrivateKey{ed25519.NewKeyFromSeed(seed)}
	for i := 0; i < 20; i++ {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		keys = append(keys, k)
	}
	if hex.EncodeToString(keys[0].Public().(ed25519.PublicKey)) != "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" {
		t.Fatal("RFC 8032 public key mismatch")
	}
	for i, k := range keys {
		pub := k.Public().(ed25519.PublicKey)
		// private conversion -> X25519 public
		xpriv, err := ecdh.X25519().NewPrivateKey(Ed25519PrivateToX25519(k))
		if err != nil {
			t.Fatal(err)
		}
		fromPriv := xpriv.PublicKey().Bytes()
		// public conversion (edwards25519 birational map)
		fromPub, err := Ed25519PublicToX25519(pub)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(fromPriv, fromPub) {
			t.Fatalf("key %d: map(ed pub) != X25519(clamp(sha512(seed)))", i)
		}
		// independent big.Int map agrees
		if !bytes.Equal(bigMap(pub), fromPub) {
			t.Fatalf("key %d: big.Int map disagrees", i)
		}
		// and the inverse map gives back the Edwards y of the ed25519 key
		y := append([]byte{}, pub...)
		y[31] &= 0x7f
		if !bytes.Equal(bigInverse(fromPub), y) {
			t.Fatalf("key %d: inverse map does not return y", i)
		}
	}
	// clamping
	c := Ed25519PrivateToX25519(keys[0])
	if c[0]&7 != 0 || c[31]&0x80 != 0 || c[31]&0x40 == 0 {
		t.Fatalf("not clamped: %x", c)
	}
	if _, err := Ed25519PublicToX25519(make([]byte, 31)); err == nil {
		t.Fatal("short public key accepted")
	}
	// about half of all y values are not on the curve: they must be refused
	refused := 0
	for y := 2; y < 50; y++ {
		enc := make([]byte, 32)
		enc[0] = byte(y)
		if _, err := Ed25519PublicToX25519(enc); err != nil {
			refused++
		}
	}
	if refused == 0 {
		t.Fatal("no off-curve point refused")
	}
}

// RFC 7748 section 6.1 (Alice): X25519 of the scalar the conversion feeds in.
func TestRFC7748X25519(t *testing.T) {
	priv, _ := hex.DecodeString("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(k.PublicKey().Bytes()) != "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a" {
		t.Fatal("RFC 7748 vector mismatch")
	}
}

func TestParseEncryptedEd25519EmptyAndWrongPassphrase(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	data := openssh(t, priv, "right")
	for name, pw := range map[string]string{"empty": "", "wrong": "nope"} {
		_, err := Parse(data, func() ([]byte, error) { return []byte(pw), nil })
		if !errors.Is(err, ErrWrongPassphrase) {
			t.Errorf("%s passphrase: got %v, want ErrWrongPassphrase", name, err)
		}
	}
	_, err = Parse(data, func() ([]byte, error) { return nil, nil })
	if !errors.Is(err, ErrWrongPassphrase) {
		t.Errorf("nil passphrase: got %v", err)
	}
	k, err := Parse(data, func() ([]byte, error) { return []byte("right"), nil })
	if err != nil || k.SSHType != TypeEd25519 {
		t.Fatalf("correct passphrase: %v", err)
	}
}

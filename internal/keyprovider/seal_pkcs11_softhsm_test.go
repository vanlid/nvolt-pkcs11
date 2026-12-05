//go:build pkcs11

package keyprovider

import (
	"bytes"
	"io"
	"os/exec"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// sealSrc is the machine's PKCS#11 key source on the SoftHSM fixture token
// (token label as given; the RSA key id is irrelevant to the sealer).
func sealSrc(mod, token string) *types.KeySource {
	return &types.KeySource{
		Source:  sourcePKCS11,
		Module:  mod,
		URI:     "pkcs11:token=" + token + ";id=%01;type=private",
		PinMode: "env",
	}
}

// withSealer opens a sealer, runs fn, and closes it (one module instance at a
// time: C_Initialize is process-wide).
func withSealer(t *testing.T, src *types.KeySource, machineID string, fn func(s seal.Sealer)) {
	t.Helper()
	s, err := NewPKCS11Sealer(src, machineID)
	if err != nil {
		t.Fatalf("NewPKCS11Sealer: %v", err)
	}
	defer func() {
		if err := s.(io.Closer).Close(); err != nil {
			t.Errorf("close sealer: %v", err)
		}
	}()
	fn(s)
}

// countSecretKeys lists the token's secret-key objects with pkcs11-tool and
// counts those labeled label.
func countSecretKeys(t *testing.T, mod, token, label string) int {
	t.Helper()
	out, err := exec.Command("pkcs11-tool", "--module", mod, "--token-label", token,
		"--login", "--pin", hsmtest.PIN, "--list-objects", "--type", "secrkey").CombinedOutput()
	if err != nil {
		t.Fatalf("pkcs11-tool --list-objects: %v\n%s", err, out)
	}
	n := 0
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "label:" && f[1] == label {
			n++
		}
	}
	return n
}

func TestPKCS11SealerRoundTrip(t *testing.T) {
	mod := hsmtest.Provision(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	src := sealSrc(mod, hsmtest.TokenLabel)

	var blob []byte
	withSealer(t, src, "machine-rt", func(s seal.Sealer) {
		if s.Name() != "tpm" {
			t.Fatalf("Name() = %q", s.Name())
		}
		var err error
		if blob, err = seal.SealSeed(s, pkcs11TestSeed); err != nil {
			t.Fatalf("SealSeed: %v", err)
		}
		got, err := seal.UnsealSeed(s, blob)
		if err != nil || !bytes.Equal(got, pkcs11TestSeed) {
			t.Fatalf("UnsealSeed (same session): %v", err)
		}
	})
	// A fresh module/session (a later nvolt run) still unseals: the key is a
	// persistent token object.
	withSealer(t, src, "machine-rt", func(s seal.Sealer) {
		got, err := seal.UnsealSeed(s, blob)
		if err != nil || !bytes.Equal(got, pkcs11TestSeed) {
			t.Fatalf("UnsealSeed (new session): %v", err)
		}
	})
}

func TestPKCS11SealerReusesKey(t *testing.T) {
	mod := hsmtest.Provision(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	src := sealSrc(mod, hsmtest.TokenLabel)

	var blobs [][]byte
	for i := 0; i < 2; i++ {
		withSealer(t, src, "machine-reuse", func(s seal.Sealer) {
			b, err := seal.SealSeed(s, pkcs11TestSeed)
			if err != nil {
				t.Fatal(err)
			}
			blobs = append(blobs, b)
		})
	}
	if n := countSecretKeys(t, mod, hsmtest.TokenLabel, "nvolt-pq-seal-machine-reuse"); n != 1 {
		t.Fatalf("token holds %d sealing keys for one machine, want 1", n)
	}
	withSealer(t, src, "machine-reuse", func(s seal.Sealer) {
		for i, b := range blobs {
			if got, err := seal.UnsealSeed(s, b); err != nil || !bytes.Equal(got, pkcs11TestSeed) {
				t.Fatalf("blob %d: %v", i, err)
			}
		}
	})
}

// TestPKCS11SealerWrongToken: a blob sealed on one token does not open on
// another, whether that token lacks the machine's sealing key (unrecoverable
// error) or holds a different key under the same label (auth failure).
func TestPKCS11SealerWrongToken(t *testing.T) {
	mod := hsmtest.Provision(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	// Second token in the same (test-scoped) SOFTHSM2_CONF token directory.
	if out, err := exec.Command("softhsm2-util", "--init-token", "--free", "--label", "nvolt-other",
		"--pin", hsmtest.PIN, "--so-pin", hsmtest.SOPIN).CombinedOutput(); err != nil {
		t.Fatalf("init second token: %v\n%s", err, out)
	}
	srcA := sealSrc(mod, hsmtest.TokenLabel)
	srcB := sealSrc(mod, "nvolt-other")

	var blob []byte
	withSealer(t, srcA, "machine-wt", func(s seal.Sealer) {
		var err error
		if blob, err = seal.SealSeed(s, pkcs11TestSeed); err != nil {
			t.Fatal(err)
		}
	})
	withSealer(t, srcB, "machine-wt", func(s seal.Sealer) {
		_, err := seal.UnsealSeed(s, blob)
		if err == nil || !strings.Contains(err.Error(), "unrecoverable") {
			t.Fatalf("unseal on a token without the key: err = %v, want unrecoverable", err)
		}
		// Unseal must not have created a key on the wrong token.
		if n := countSecretKeys(t, mod, "nvolt-other", "nvolt-pq-seal-machine-wt"); n != 0 {
			t.Fatalf("Unseal generated %d keys", n)
		}
		// Now give token B its own key under the same label.
		if _, err := seal.SealSeed(s, pkcs11TestSeed); err != nil {
			t.Fatal(err)
		}
		got, err := seal.UnsealSeed(s, blob)
		if err == nil {
			t.Fatalf("token B unsealed token A's blob (got %d bytes)", len(got))
		}
	})
}

// TestPKCS11SealerTwoMachinesOneToken (Review Focus 3).
func TestPKCS11SealerTwoMachinesOneToken(t *testing.T) {
	mod := hsmtest.Provision(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	src := sealSrc(mod, hsmtest.TokenLabel)
	var b1 []byte
	withSealer(t, src, "machine-one", func(s seal.Sealer) {
		var err error
		if b1, err = seal.SealSeed(s, pkcs11TestSeed); err != nil {
			t.Fatal(err)
		}
	})
	withSealer(t, src, "machine-two", func(s seal.Sealer) {
		if _, err := seal.SealSeed(s, pkcs11TestSeed); err != nil {
			t.Fatal(err)
		}
		if _, err := seal.UnsealSeed(s, b1); err == nil {
			t.Fatal("machine-two unsealed machine-one's blob")
		}
	})
	for _, l := range []string{"nvolt-pq-seal-machine-one", "nvolt-pq-seal-machine-two"} {
		if n := countSecretKeys(t, mod, hsmtest.TokenLabel, l); n != 1 {
			t.Fatalf("%s: %d keys, want 1", l, n)
		}
	}
}

// TestPKCS11SealerFromLoggedInSession (Review Focus 4): a sealer built on the
// RSA decrypt path's already-logged-in, read-only session seals (generating
// the key) and unseals without any PIN source at all.
func TestPKCS11SealerFromLoggedInSession(t *testing.T) {
	mod := hsmtest.Provision(t)
	m, err := pkcs11.Open(mod)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	sess, err := m.OpenSession(hsmtest.TokenLabel) // read-only, as loadPKCS11Decrypter
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if err := sess.Login(hsmtest.PIN); err != nil {
		t.Fatal(err)
	}
	// No PIN is available from here on: a second login attempt would fail.
	t.Setenv("NVOLT_PKCS11_PIN", "")

	s, err := newPKCS11SealerFromSession(sess, "machine-sess", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := seal.SealSeed(s, pkcs11TestSeed)
	if err != nil {
		t.Fatalf("seal on shared session: %v", err)
	}
	got, err := seal.UnsealSeed(s, blob)
	if err != nil || !bytes.Equal(got, pkcs11TestSeed) {
		t.Fatalf("unseal on shared session: %v", err)
	}
}

// TestPKCS11SealerRefusesWeakKeySoftHSM: an AES key planted under the
// machine's sealing label by another tool, extractable and not sensitive, is
// refused (never sealed under, never deleted).
func TestPKCS11SealerRefusesWeakKeySoftHSM(t *testing.T) {
	mod := hsmtest.Provision(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	label := "nvolt-pq-seal-machine-weak"
	out, err := exec.Command("pkcs11-tool", "--module", mod, "--token-label", hsmtest.TokenLabel,
		"--login", "--pin", hsmtest.PIN, "--keygen", "--key-type", "AES:32", "--label", label,
		"--extractable").CombinedOutput()
	if err != nil {
		t.Fatalf("pkcs11-tool --keygen (weak AES key): %v\n%s", err, out)
	}
	withSealer(t, sealSrc(mod, hsmtest.TokenLabel), "machine-weak", func(s seal.Sealer) {
		_, err := seal.SealSeed(s, pkcs11TestSeed)
		if err == nil {
			t.Fatal("sealed under an extractable key")
		}
		for _, want := range []string{label, "non-extractable", "CKA_EXTRACTABLE", "stays v1", "--sealer fido2"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q lacks %q", err, want)
			}
		}
	})
	if n := countSecretKeys(t, mod, hsmtest.TokenLabel, label); n != 1 {
		t.Fatalf("token holds %d keys labeled %s after refusal, want the 1 planted key", n, label)
	}
}

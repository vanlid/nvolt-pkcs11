//go:build pkcs11

package keyprovider

import (
	"bytes"
	"os"
	"os/exec"
	"testing"
	"time"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// TestTPMSealerSharesDecrypterSession: in one process the RSA decrypter and
// the tpm sealer (SealerFor) share one logged-in session on the token, in
// either order — a second pkcs11.Open of the module would fail with
// CKR_CRYPTOKI_ALREADY_INITIALIZED, and closing it would C_Finalize the
// library under the other. Closing one leaves the other working; the
// session closes with the last holder.
//
// Like TestPushPullThroughPKCS11Machine it runs in a child process (SoftHSM
// state is not reliable across repeated init/finalize in one process).
func TestTPMSealerSharesDecrypterSession(t *testing.T) {
	if os.Getenv("NVOLT_SHARED_CHILD") != "1" {
		hsmtest.Provision(t)
		cmd := exec.Command(os.Args[0], "-test.run", "^TestTPMSealerSharesDecrypterSession$", "-test.v")
		cmd.Env = append(os.Environ(), "NVOLT_SHARED_CHILD=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("child process failed: %v\n%s", err, out)
		}
		return
	}
	mod := os.Getenv("NVOLT_TEST_PKCS11_MODULE")
	if mod == "" {
		t.Skip("set NVOLT_TEST_PKCS11_MODULE to run")
	}
	testhome.Set(t, t.TempDir())
	t.Setenv("NVOLT_CONFIG", "")
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)

	src, pub, err := Enroll(mod, "pkcs11:token="+hsmtest.TokenLabel+";id=%01;type=private", "env",
		func() (string, error) { return hsmtest.PIN, nil })
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if err := vault.InitializeHomeDirectory(); err != nil {
		t.Fatal(err)
	}
	hp, err := vault.GetHomePaths()
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := nvcrypto.EncodePublicKeyPEM(pub)
	if err != nil {
		t.Fatal(err)
	}
	src.PQSealer = SealerTPM
	mi := &types.MachineInfo{ID: "m-shared", PublicKey: string(pubPEM), Hostname: "test", CreatedAt: time.Now(), KeySource: &src}
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}

	aes, err := nvcrypto.GenerateAESKey()
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := nvcrypto.WrapKey(pub, aes)
	if err != nil {
		t.Fatal(err)
	}
	unwrap := func(step string) {
		t.Helper()
		dec, closeDec, err := LoadDecrypter()
		if err != nil {
			t.Fatalf("%s: LoadDecrypter: %v", step, err)
		}
		defer func() { _ = closeDec() }()
		got, err := nvcrypto.UnwrapKey(dec, wrapped)
		if err != nil || !bytes.Equal(got, aes) {
			t.Fatalf("%s: unwrap: %v", step, err)
		}
	}
	seed := bytes.Repeat([]byte{0x42}, 64)
	var blob []byte

	// (a) decrypter first (pull), then the sealer.
	dec, closeDec, err := LoadDecrypter()
	if err != nil {
		t.Fatalf("LoadDecrypter: %v", err)
	}
	s, err := SealerFor(mi.ID, &src)
	if err != nil {
		t.Fatalf("SealerFor tpm with the decrypter open: %v", err)
	}
	if ps, ok := s.(*pkcs11Sealer); !ok || ps.tok.(sessionAESToken).sess != dec.(*pkcs11Decrypter).sess {
		t.Fatal("tpm sealer did not reuse the decrypter's session")
	}
	if blob, err = seal.SealSeed(s, seed); err != nil {
		t.Fatalf("SealSeed: %v", err)
	}
	CloseSealer(s)
	if got, err := nvcrypto.UnwrapKey(dec, wrapped); err != nil || !bytes.Equal(got, aes) {
		t.Fatalf("decrypter after the sealer closed: %v", err)
	}
	if err := closeDec(); err != nil {
		t.Fatalf("close decrypter: %v", err)
	}
	if n := len(tokens); n != 0 {
		t.Fatalf("%d shared token(s) still open after every holder closed", n)
	}

	// (b) sealer first (machine upgrade), then the decrypter.
	s, err = SealerFor(mi.ID, &src)
	if err != nil {
		t.Fatalf("SealerFor tpm: %v", err)
	}
	dec2, closeDec2, err := LoadDecrypter()
	if err != nil {
		t.Fatalf("LoadDecrypter with the sealer open: %v", err)
	}
	if s.(*pkcs11Sealer).tok.(sessionAESToken).sess != dec2.(*pkcs11Decrypter).sess {
		t.Fatal("decrypter did not reuse the tpm sealer's session")
	}
	if got, err := nvcrypto.UnwrapKey(dec2, wrapped); err != nil || !bytes.Equal(got, aes) {
		t.Fatalf("unwrap with the sealer open: %v", err)
	}
	_ = closeDec2()
	if got, err := seal.UnsealSeed(s, blob); err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("unseal after the decrypter closed: %v", err)
	}
	CloseSealer(s)
	CloseSealer(s) // idempotent
	if n := len(tokens); n != 0 {
		t.Fatalf("%d shared token(s) still open", n)
	}

	// (c) LoadPQKey-style unseal from disk on a fresh open, then unwrap again.
	p, err := SealedPath(mi.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := seal.WriteSealed(p, blob); err != nil {
		t.Fatal(err)
	}
	got, err := UnsealSeed(mi.ID, &src)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("UnsealSeed: %v", err)
	}
	unwrap("after UnsealSeed")
}

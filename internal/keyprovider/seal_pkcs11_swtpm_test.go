//go:build linux && (pkcs11 || tpm_static)

package keyprovider

import (
	"bytes"
	"io"
	"runtime"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// swtpmSealSrc brings up the swtpm-backed wolfPKCS11 token (see
// scripts/swtpm-test.sh) and returns the machine key source the tpm sealer
// opens. The module path is the purego module file; the tpm_static loader
// ignores it (module linked in).
func swtpmSealSrc(t *testing.T) (src sealSource) {
	t.Helper()
	mod, pin := hsmtest.Swtpm(t)
	t.Setenv("NVOLT_PKCS11_PIN", pin)
	toks, err := pkcs11.ListTokensAndKeys(mod)
	if err != nil || len(toks) == 0 {
		t.Fatalf("ListTokensAndKeys: %d tokens, %v", len(toks), err)
	}
	label := toks[0].Label
	m, err := pkcs11.Open(mod)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.EnsureTokenInitialized(label, pin, nil); err != nil {
		_ = m.Close()
		t.Fatalf("EnsureTokenInitialized: %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	return sealSource{mod: mod, token: label}
}

type sealSource struct{ mod, token string }

func (ss sealSource) keySource() *types.KeySource {
	return &types.KeySource{
		Source:  sourcePKCS11,
		Module:  ss.mod,
		URI:     "pkcs11:token=" + ss.token + ";id=%01;type=private",
		PinMode: "env",
	}
}

// withSwtpmSealer opens a sealer (NewPKCS11Sealer), runs fn and closes it.
func withSwtpmSealer(t *testing.T, src *types.KeySource, machineID string, fn func(s seal.Sealer)) {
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

// TestPKCS11SealerSwtpm: the tpm seed sealer (NewPKCS11Sealer: AES-256-GCM
// under a non-extractable token key) seals and unseals on the swtpm-backed
// TPM token, the key persists across module instances, and another machine
// id cannot open the blob.
func TestPKCS11SealerSwtpm(t *testing.T) {
	// One OS thread for the whole test: this checks the sealer, not thread
	// affinity (internal/pkcs11's TestSwtpmThreadAffinity covers that).
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	ss := swtpmSealSrc(t)
	src := ss.keySource()

	var blob []byte
	withSwtpmSealer(t, src, "machine-swtpm", func(s seal.Sealer) {
		if s.Name() != SealerTPM {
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
	withSwtpmSealer(t, src, "machine-swtpm", func(s seal.Sealer) {
		got, err := seal.UnsealSeed(s, blob)
		if err != nil || !bytes.Equal(got, pkcs11TestSeed) {
			t.Fatalf("UnsealSeed (new module instance): %v", err)
		}
	})
	withSwtpmSealer(t, src, "machine-swtpm-other", func(s seal.Sealer) {
		if _, err := seal.UnsealSeed(s, blob); err == nil {
			t.Fatal("another machine id unsealed the blob")
		}
	})
}

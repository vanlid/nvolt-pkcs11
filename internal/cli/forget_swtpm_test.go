//go:build linux && (pkcs11 || tpm_static)

package cli

import (
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/seal"
)

// TestSwtpmForgetCLI (rc2 item 26): on the swtpm-backed TPM token, a
// machine with a TPM-generated P-256 key and a tpm seal key is forgotten
// through `machine forget <id> --yes` (in process): key pair, seal key,
// sealed file and machine-info are gone; another key on the token stays.
func TestSwtpmForgetCLI(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	mod, pin := hsmtest.Swtpm(t)
	t.Setenv("NVOLT_PKCS11_PIN", pin)
	noKeychain(t)
	toks, err := pkcs11.ListTokensAndKeys(mod)
	if err != nil || len(toks) == 0 {
		t.Fatalf("ListTokensAndKeys: %v", err)
	}
	label := toks[0].Label
	keyID, keepID := []byte{0x6a}, []byte{0x6b}
	withRW := func(fn func(s *pkcs11.Session)) {
		t.Helper()
		m, err := pkcs11.Open(mod)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = m.Close() }()
		if _, err := m.EnsureTokenInitialized(label, pin, nil); err != nil {
			t.Fatal(err)
		}
		s, err := m.OpenSessionRW(label)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		if err := s.Login(pin); err != nil {
			t.Fatal(err)
		}
		fn(s)
	}
	withRW(func(s *pkcs11.Session) {
		c, _ := pkcs11.CurveByKeyType("p256")
		for _, id := range [][]byte{keyID, keepID} {
			_, _ = s.DestroyKeyObjectsByID(id)
			if _, err := s.GenerateECKeyPair("nvolt-forget-cli", id, c, true); err != nil {
				t.Fatalf("GenerateECKeyPair: %v", err)
			}
		}
	})
	t.Cleanup(func() { withRW(func(s *pkcs11.Session) { _, _ = s.DestroyKeyObjectsByID(keepID) }) })

	testhome.Set(t, t.TempDir())
	t.Setenv("NVOLT_CONFIG", "")
	t.Chdir(t.TempDir())
	uri := "pkcs11:token=" + label + ";id=%6a;type=private"
	if out, err := captureStdout(func() error { return enrollPKCS11Machine(mod, uri, "env") }); err != nil {
		t.Fatalf("enroll: %v\n%s", err, out)
	}
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		t.Fatal(err)
	}
	src := *mi.KeySource
	src.PQSealer = keyprovider.SealerTPM
	s, err := keyprovider.SealerFor(mi.ID, &src)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := seal.SealSeed(s, make([]byte, 64))
	keyprovider.CloseSealer(s)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	sp, _ := keyprovider.SealedPath(mi.ID)
	if err := seal.WriteSealed(sp, blob); err != nil {
		t.Fatal(err)
	}
	mi.KeySource = &src
	hp, _ := vault.GetHomePaths()
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		t.Fatal(err)
	}

	out, err := forget(t, mi.ID, false, false, true)
	if err != nil {
		t.Fatalf("forget: %v\n%s", err, out)
	}
	sealLabel, _ := keyprovider.SealKeyLabels(mi.ID)
	withRW(func(s *pkcs11.Session) {
		if n, err := s.CountKeyObjectsByID(keyID); err != nil || n != 0 {
			t.Fatalf("key pair left: %d %v", n, err)
		}
		if n, err := s.CountKeyObjectsByID(keepID); err != nil || n == 0 {
			t.Fatalf("other key touched: %d %v", n, err)
		}
		if _, found, err := s.FindSecretKey(sealLabel); err != nil || found {
			t.Fatalf("seal key left (%v)", err)
		}
	})
	if vault.FileExists(sp) || vault.FileExists(hp.MachineInfo) {
		t.Fatalf("files left:\n%s", out)
	}
	if !strings.Contains(out, "Destroyed seal key") {
		t.Fatalf("output:\n%s", out)
	}
}

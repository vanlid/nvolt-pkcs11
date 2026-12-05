//go:build pkcs11 && linux

package pkcs11

import (
	"crypto/rand"
	"crypto/rsa"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
)

// rc2 item 24 D on SoftHSM: discovery reports CKF_HW_SLOT (false for SoftHSM)
// and per key CKA_LOCAL (true for a generated key, false for an imported one),
// pre-login from the public object, and the private object's CKA_SENSITIVE /
// CKA_NEVER_EXTRACTABLE / CKA_EXTRACTABLE once logged in.
func TestSoftHSMProtectionAttrs(t *testing.T) {
	mod := hsmtest.Provision(t)
	genID, impID := []byte{0x61}, []byte{0x62}
	func() {
		m, err := Open(mod)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = m.Close() }()
		s, err := m.OpenSessionRW(hsmtest.TokenLabel)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()
		if err := s.Login(hsmtest.PIN); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GenerateRSAKeyPair("item24-gen", genID, 2048); err != nil {
			t.Fatal(err)
		}
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		if _, err := s.ImportRSAPrivateKey("item24-imp", impID, k); err != nil {
			t.Fatal(err)
		}
		// Logged in: the private objects are visible.
		for _, ki := range s.listKeysOnToken(hsmtest.TokenLabel, true) {
			switch string(ki.ID) {
			case string(genID):
				a := ki.Attrs
				if a.Local == nil || !*a.Local || a.Sensitive == nil || !*a.Sensitive ||
					a.NeverExtractable == nil || !*a.NeverExtractable {
					t.Errorf("generated key attrs: %s", fmtAttrs(a))
				}
			case string(impID):
				a := ki.Attrs
				if a.Local == nil || *a.Local {
					t.Errorf("imported key must be CKA_LOCAL=false: %s", fmtAttrs(a))
				}
			}
		}
	}()

	toks, err := ListTokensAndKeys(mod)
	if err != nil {
		t.Fatal(err)
	}
	var found int
	for _, tok := range toks {
		if tok.Label != hsmtest.TokenLabel {
			continue
		}
		// rc2 item 24 E: SoftHSM can hold AES keys and do AES-GCM.
		if ok, known := tok.AESGCMSupport(); !ok || !known {
			t.Errorf("SoftHSM AESGCMSupport = %v, %v; want true, true (mechs %v)", ok, known, tok.SealMechs)
		}
		if tok.HWSlot == nil || *tok.HWSlot {
			t.Errorf("SoftHSM slot: HWSlot=%v, want false", tok.HWSlot)
		}
		for _, ki := range tok.Keys {
			switch string(ki.ID) {
			case string(genID):
				found++
				if ki.Attrs.Local == nil || !*ki.Attrs.Local {
					t.Errorf("pre-login generated key: %s", fmtAttrs(ki.Attrs))
				}
			case string(impID):
				found++
				if ki.Attrs.Local == nil || *ki.Attrs.Local {
					t.Errorf("pre-login imported key: %s", fmtAttrs(ki.Attrs))
				}
			}
		}
	}
	if found != 2 {
		t.Fatalf("listed %d of the 2 test keys", found)
	}
}

func fmtAttrs(a KeyAttrs) string {
	f := func(p *bool) string {
		if p == nil {
			return "nil"
		}
		if *p {
			return "true"
		}
		return "false"
	}
	return "local=" + f(a.Local) + " sensitive=" + f(a.Sensitive) + " neverExtractable=" + f(a.NeverExtractable) +
		" extractable=" + f(a.Extractable) + " alwaysAuth=" + f(a.AlwaysAuthenticate)
}

package keyprovider

import (
	"testing"

	"github.com/iluxav/nvolt/internal/pkcs11"
)

// rc2 item 26: the token classification machine forget relies on. PIV
// cards and YubiKeys are never touched; TPM, SoftHSM and other tokens are.
func TestIsPIVTokenForForget(t *testing.T) {
	cases := []struct {
		module string
		tok    pkcs11.TokenIdentity
		piv    bool
	}{
		{"embedded", pkcs11.TokenIdentity{Label: "wolfPKCS11"}, false},
		{`C:\Program Files\pqvolt\wolfpkcs11.dll`, pkcs11.TokenIdentity{Label: "wolfPKCS11"}, false},
		{"/usr/lib/softhsm/libsofthsm2.so", pkcs11.TokenIdentity{Label: "nvolt-test", Manufacturer: "SoftHSM project", Model: "SoftHSM v2"}, false},
		{"/usr/lib/x86_64-linux-gnu/pkcs11/libtpm2_pkcs11.so", pkcs11.TokenIdentity{Label: "nvolt"}, false},
		{"/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so", pkcs11.TokenIdentity{Label: "PIV_II"}, true},
		{"/Library/OpenSC/lib/opensc-pkcs11.so", pkcs11.TokenIdentity{Label: "OpenPGP card (User PIN)"}, true}, // any OpenSC token
		{"/usr/local/lib/libykcs11.dylib", pkcs11.TokenIdentity{Label: "YubiKey PIV #123"}, true},
		{"/usr/lib/p11-kit-proxy.so", pkcs11.TokenIdentity{Label: "token", Manufacturer: "Yubico (www.yubico.com)"}, true},
		{"/usr/lib/p11-kit-proxy.so", pkcs11.TokenIdentity{Label: "my card", Model: "PIV"}, true},
	}
	for _, c := range cases {
		if got := IsPIVToken(c.module, c.tok); got != c.piv {
			t.Errorf("IsPIVToken(%q, %+v) = %v, want %v", c.module, c.tok, got, c.piv)
		}
	}
}

func TestSealKeyLabels(t *testing.T) {
	cur, old := SealKeyLabels("m-1")
	if cur != "nvolt-pq-seal-m-1" || old != "nvolt-pq-seal-m-1.old" {
		t.Fatalf("labels %q %q", cur, old)
	}
}

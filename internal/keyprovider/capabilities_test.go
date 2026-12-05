package keyprovider

import (
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/pkcs11"
)

func TestHardwareForModule(t *testing.T) {
	cases := []struct {
		module, token string
		want          Hardware
	}{
		{"embedded", "wolfPKCS11", HardwareTPM},
		{"builtin", "wolfPKCS11", HardwareTPM},
		{"/usr/lib/libwolfpkcs11.so", "wolfPKCS11", HardwareTPM},
		{`C:\pqvolt\wolfpkcs11-tpm.dll`, "x", HardwareTPM},
		{"/opt/homebrew/lib/opensc-pkcs11.so", "PIV_II", HardwarePIV},
		{"/opt/homebrew/lib/opensc-pkcs11.so", "YubiKey PIV #123", HardwarePIV},
		{"/usr/lib/libykcs11.so", "YubiKey PIV #1", HardwarePIV},
		{"/opt/homebrew/lib/opensc-pkcs11.so", "OpenPGP card (User PIN)", HardwareToken},
		{"/usr/lib/softhsm/libsofthsm2.so", "nvolt-test", HardwareToken},
		{"/work/src/internal/pkcs11/dist/module.bin", "wolfPKCS11", HardwareTPM},
	}
	for _, c := range cases {
		if got := HardwareForModule(c.module, c.token); got != c.want {
			t.Errorf("HardwareForModule(%q, %q) = %s, want %s", c.module, c.token, got, c.want)
		}
	}
}

// TestCheckKeySchemeSelection: the scheme follows the key type, per
// hardware (item 20B table).
func TestCheckKeySchemeSelection(t *testing.T) {
	ok := []struct {
		hw     Hardware
		kt     string
		bits   int
		scheme string
	}{
		{HardwareFile, "rsa", 2048, "rsa-oaep-sha256"},
		{HardwareFile, "rsa", 4096, "rsa-oaep-sha256"},
		{HardwareFile, "p256", 256, "p256-ecdh"},
		{HardwareFile, "p384", 384, "p384-ecdh"},
		{HardwareFile, "p521", 521, "p521-ecdh"},
		{HardwareFile, "x25519", 256, "x25519"},
		{HardwareTPM, "rsa", 2048, "rsa-oaep-sha256"},
		{HardwareTPM, "", 3072, "rsa-oaep-sha256"},
		{HardwareTPM, "p256", 256, "p256-ecdh"},
		{HardwareTPM, "p384", 384, "p384-ecdh"},
		{HardwarePIV, "rsa", 2048, "rsa-oaep-sha256"},
		{HardwarePIV, "rsa", 0, "rsa-oaep-sha256"}, // size hidden pre-login
		{HardwarePIV, "p256", 256, "p256-ecdh"},
		{HardwarePIV, "p384", 384, "p384-ecdh"},
		{HardwareToken, "rsa", 4096, "rsa-oaep-sha256"},
		{HardwareToken, "p521", 521, "p521-ecdh"},
		{HardwareSecureEnclave, "p256", 256, "p256-ecdh"},
	}
	for _, c := range ok {
		scheme, err := CheckKey(c.hw, c.kt, c.bits, nil)
		if err != nil || scheme != c.scheme {
			t.Errorf("CheckKey(%s, %s, %d) = %q, %v; want %q", c.hw, c.kt, c.bits, scheme, err, c.scheme)
		}
	}
}

// TestCheckKeyRefusals: refused keys say why.
func TestCheckKeyRefusals(t *testing.T) {
	refused := []struct {
		hw   Hardware
		kt   string
		bits int
		want []string
	}{
		{HardwareTPM, "p521", 521, []string{"P-521", "TPM"}},
		{HardwareTPM, "x25519", 256, []string{"TPM", "X25519"}},
		{HardwareTPM, "ed25519", 256, []string{"Ed25519", "signature-only"}},
		{HardwarePIV, "p521", 521, []string{"P-521", "PIV"}},
		{HardwarePIV, "ed25519", 256, []string{"Ed25519", "5.7", "OpenSC"}},
		{HardwarePIV, "x25519", 256, []string{"X25519", "5.7", "OpenSC"}},
		{HardwareToken, "x25519", 256, []string{"X25519", "token"}},
		{HardwareSecureEnclave, "p384", 384, []string{"Secure Enclave", "P-256"}},
		{HardwareFile, "ed25519", 256, []string{"Ed25519", "signature-only"}},
		{HardwareTPM, "rsa", 1024, []string{"RSA-1024", "too small"}},
		{HardwareToken, "secp256k1", 256, []string{"secp256k1"}},
		{HardwareToken, "ec", 0, []string{"curve"}},
		{HardwareToken, "unknown", 0, []string{"not supported"}},
	}
	for _, c := range refused {
		_, err := CheckKey(c.hw, c.kt, c.bits, nil)
		if err == nil {
			t.Errorf("CheckKey(%s, %s) accepted", c.hw, c.kt)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("CheckKey(%s, %s) = %q, missing %q", c.hw, c.kt, err, w)
			}
		}
	}
}

func mechs(m map[uintptr]pkcs11.MechInfo) *TokenMechs { return &TokenMechs{Probed: true, Info: m} }

// TestCheckKeyMechanisms: a token whose module lacks ECDH (or only up to a
// smaller size) cannot use its EC keys; unknown mechanisms keep the table.
func TestCheckKeyMechanisms(t *testing.T) {
	noECDH := mechs(map[uintptr]pkcs11.MechInfo{pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN: {MinKeySize: 1024, MaxKeySize: 4096}})
	if _, err := CheckKey(HardwareToken, "p256", 256, noECDH); err == nil || !strings.Contains(err.Error(), "CKM_ECDH1_DERIVE") {
		t.Fatalf("no ECDH: %v", err)
	}
	if _, err := CheckKey(HardwareToken, "rsa", 2048, noECDH); err != nil {
		t.Fatalf("RSA without ECDH: %v", err)
	}
	small := mechs(map[uintptr]pkcs11.MechInfo{pkcs11.CKM_ECDH1_DERIVE: {MinKeySize: 256, MaxKeySize: 256, Flags: pkcs11.CKF_DERIVE}})
	if _, err := CheckKey(HardwareToken, "p384", 384, small); err == nil || !strings.Contains(err.Error(), "256") {
		t.Fatalf("ECDH up to 256 bits accepted P-384: %v", err)
	}
	if _, err := CheckKey(HardwareToken, "p256", 256, small); err != nil {
		t.Fatalf("P-256 with ECDH 256: %v", err)
	}
	unknown := &TokenMechs{Probed: false}
	if _, err := CheckKey(HardwareTPM, "p256", 256, unknown); err != nil {
		t.Fatalf("unprobed mechanisms must fall back to the table: %v", err)
	}
	// Some modules report EC sizes in bytes (32/48/66) instead of bits.
	bytesSized := mechs(map[uintptr]pkcs11.MechInfo{pkcs11.CKM_ECDH1_DERIVE: {MinKeySize: 32, MaxKeySize: 66, Flags: pkcs11.CKF_DERIVE}})
	if _, err := CheckKey(HardwareToken, "p521", 521, bytesSized); err != nil {
		t.Fatalf("byte-sized ECDH range: %v", err)
	}
}

func TestGenerateChoicesAndDefault(t *testing.T) {
	full := mechs(map[uintptr]pkcs11.MechInfo{
		pkcs11.CKM_ECDH1_DERIVE:          {MinKeySize: 256, MaxKeySize: 521, Flags: pkcs11.CKF_DERIVE},
		pkcs11.CKM_EC_KEY_PAIR_GEN:       {MinKeySize: 256, MaxKeySize: 521, Flags: pkcs11.CKF_GENERATE_KEY_PAIR},
		pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN: {MinKeySize: 1024, MaxKeySize: 4096, Flags: pkcs11.CKF_GENERATE_KEY_PAIR},
	})
	cases := []struct {
		hw      Hardware
		m       *TokenMechs
		choices string
		def     string
	}{
		{HardwareTPM, full, "rsa2048 rsa3072 rsa4096 p256 p384", "p256"},
		{HardwareTPM, &TokenMechs{}, "rsa2048 rsa3072 p256 p384", "p256"},
		{HardwareTPM, mechs(map[uintptr]pkcs11.MechInfo{pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN: {MinKeySize: 2048, MaxKeySize: 2048}}), "rsa2048", "rsa2048"},
		{HardwareToken, full, "rsa2048 rsa3072 rsa4096 p256 p384 p521", "rsa2048"},
		{HardwarePIV, full, "rsa2048 p256 p384", "p256"},
	}
	for _, c := range cases {
		got := GenerateChoices(c.hw, c.m)
		names := make([]string, len(got))
		for i, g := range got {
			names[i] = g.Name
		}
		if strings.Join(names, " ") != c.choices {
			t.Errorf("%s: choices %q, want %q", c.hw, names, c.choices)
		}
		if d := DefaultNewKeyType(c.hw, c.m); d != c.def {
			t.Errorf("%s: default %q, want %q", c.hw, d, c.def)
		}
	}
	if _, err := ParseGenKeyType("rsa1024"); err == nil {
		t.Fatal("rsa1024 accepted")
	}
	if g, err := ParseGenKeyType("p384"); err != nil || g.KeyType != "p384" || g.Bits != 384 {
		t.Fatalf("p384: %+v %v", g, err)
	}
	if g, err := ParseGenKeyType("rsa3072"); err != nil || g.KeyType != "rsa" || g.Bits != 3072 {
		t.Fatalf("rsa3072: %+v %v", g, err)
	}
}

func TestCapabilityTableDocumented(t *testing.T) {
	for _, hw := range []Hardware{HardwareFile, HardwareTPM, HardwarePIV, HardwareSecureEnclave, HardwareToken} {
		c := CapabilityFor(hw)
		if c.Name == "" || len(c.KeyTypes) == 0 {
			t.Fatalf("%s: %+v", hw, c)
		}
	}
	if s := CapabilitySummary(); !strings.Contains(s, "TPM") || !strings.Contains(s, "P-384") {
		t.Fatalf("summary: %s", s)
	}
}

// pqvolt never generates on a PIV card, whatever the module path: the token
// label, manufacturer or model (PIV, Yubico, YubiKey), or an OpenSC/ykcs11
// module, is enough.
func TestRefusePIVGenerate(t *testing.T) {
	for _, c := range []struct {
		module string
		tok    pkcs11.TokenIdentity
		refuse bool
	}{
		{"/usr/lib/p11-kit-proxy.so", pkcs11.TokenIdentity{Label: "YubiKey PIV #123", Manufacturer: "Yubico (www.yubico.com)", Model: "YubiKey YK5"}, true},
		{"/usr/lib/p11-kit-proxy.so", pkcs11.TokenIdentity{Label: "my token", Manufacturer: "Yubico", Model: "x"}, true},
		{"/opt/vendor/libfoo.so", pkcs11.TokenIdentity{Label: "card", Manufacturer: "acme", Model: "yubikey 5"}, true},
		{"/opt/vendor/libfoo.so", pkcs11.TokenIdentity{Label: "piv_ii", Manufacturer: "piv_II", Model: "PKCS#15 emulated"}, true},
		{"/usr/lib/opensc-pkcs11.so", pkcs11.TokenIdentity{Label: "OpenPGP card (User PIN)", Manufacturer: "ZeitControl", Model: "PKCS#15 emulated"}, true},
		{`C:\Program Files\Yubico\YKCS11.dll`, pkcs11.TokenIdentity{Label: "slot", Manufacturer: "x", Model: "y"}, true},
		{"/usr/lib/softhsm/libsofthsm2.so", pkcs11.TokenIdentity{Label: "nvolt", Manufacturer: "SoftHSM project", Model: "SoftHSM v2"}, false},
		{"embedded", pkcs11.TokenIdentity{Label: "wolfPKCS11", Manufacturer: "wolfSSL", Model: "wolfPKCS11"}, false},
	} {
		err := RefusePIVGenerate(c.module, c.tok)
		if (err != nil) != c.refuse {
			t.Errorf("RefusePIVGenerate(%q, %+v) = %v, want refuse=%v", c.module, c.tok, err, c.refuse)
		}
	}
}

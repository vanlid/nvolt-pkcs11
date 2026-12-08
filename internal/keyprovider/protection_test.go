package keyprovider

import (
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/pkcs11"
)

func bp(v bool) *bool { return &v }

func TestClassifyTokenProtection(t *testing.T) {
	cases := []struct {
		name string
		in   TokenProtectionInput
		want ProtectionLevel
	}{
		{"wolf TPM without B", TokenProtectionInput{Hardware: HardwareTPM}, ProtectionTPMSoftPIN},
		{"TPM module that checks the PIN", TokenProtectionInput{Hardware: HardwareTPM, Module: ModuleProtection{TPMChecksPIN: true}}, ProtectionTPMPIN},
		{"PIV", TokenProtectionInput{Hardware: HardwarePIV, HWSlot: bp(true)}, ProtectionHardwarePIN},
		{"PIV, slot flag unknown", TokenProtectionInput{Hardware: HardwarePIV}, ProtectionHardwarePIN},
		{"hardware slot (HSM, OpenPGP card)", TokenProtectionInput{Hardware: HardwareToken, HWSlot: bp(true)}, ProtectionHardwarePIN},
		{"SoftHSM by name wins over the slot flag", TokenProtectionInput{Hardware: HardwareToken, SoftwareModule: true, HWSlot: bp(true)}, ProtectionSoftware},
		{"no hardware slot", TokenProtectionInput{Hardware: HardwareToken, HWSlot: bp(false)}, ProtectionSoftware},
		{"slot flag unknown", TokenProtectionInput{Hardware: HardwareToken}, ProtectionSoftware},
		{"file key", TokenProtectionInput{Hardware: HardwareFile}, ProtectionSoftware},
	}
	for _, c := range cases {
		if got := ClassifyTokenProtection(c.in); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestModuleProtectionFor(t *testing.T) {
	if !ModuleProtectionFor(HardwareTPM, "/usr/lib/x86_64-linux-gnu/pkcs11/libtpm2_pkcs11.so.1", "").TPMChecksPIN {
		t.Error("tpm2-pkcs11 must report a TPM-checked PIN")
	}
	if ModuleProtectionFor(HardwareTPM, "embedded", "wolfTPM").TPMChecksPIN {
		t.Error("wolfPKCS11 without item 24 B must not report a TPM-checked PIN")
	}
	if ModuleProtectionFor(HardwarePIV, "libtpm2_pkcs11.so", "").TPMChecksPIN {
		t.Error("only TPM hardware gets a TPM capability")
	}
	// Part B's hook: a model string listed in tpmSealedPINModels.
	old := tpmSealedPINModels
	t.Cleanup(func() { tpmSealedPINModels = old })
	tpmSealedPINModels = []string{"test-sealed"}
	if !ModuleProtectionFor(HardwareTPM, "embedded", " TEST-SEALED ").TPMChecksPIN {
		t.Error("a listed model must report a TPM-checked PIN")
	}
}

func TestTokenProtection(t *testing.T) {
	cases := []struct {
		module string
		tok    pkcs11.TokenListing
		tpm    bool
		want   ProtectionLevel
	}{
		{"embedded", pkcs11.TokenListing{Label: "wolfPKCS11"}, true, ProtectionTPMSoftPIN},
		{"/usr/lib/softhsm/libsofthsm2.so", pkcs11.TokenListing{Label: "t", HWSlot: bp(true)}, false, ProtectionSoftware},
		{"/usr/lib/opensc-pkcs11.so", pkcs11.TokenListing{Label: "YubiKey PIV #123", HWSlot: bp(true)}, false, ProtectionHardwarePIN},
		{"/usr/lib/opensc-pkcs11.so", pkcs11.TokenListing{Label: "OpenPGP card (User PIN)", HWSlot: bp(true)}, false, ProtectionHardwarePIN},
		{"/usr/lib/libtpm2_pkcs11.so", pkcs11.TokenListing{Label: "nvolt"}, false, ProtectionTPMPIN},
		{`C:\Windows\System32\wolfpkcs11.dll`, pkcs11.TokenListing{Label: "wolfPKCS11"}, false, ProtectionTPMSoftPIN},
		// rc2 item 24 B: the sealed built-in module, migrated or fresh store.
		{"embedded", pkcs11.TokenListing{Label: "wolfPKCS11", Model: pkcs11.SealedWolfModel}, true, ProtectionTPMPIN},
		// ... and a p11/rc1 store it has not migrated yet (PIN still in software).
		{"embedded", pkcs11.TokenListing{Label: "wolfPKCS11", Model: pkcs11.SealedWolfModel,
			TokenFlags: pkcs11.CKF_USER_PIN_TO_BE_CHANGED}, true, ProtectionTPMSoftPIN},
	}
	for _, c := range cases {
		if got := TokenProtection(c.module, c.tok, c.tpm); got != c.want {
			t.Errorf("%s / %q: got %q, want %q", c.module, c.tok.Label, got, c.want)
		}
	}
}

func TestKeyOrigin(t *testing.T) {
	cases := []struct {
		name          string
		a             pkcs11.KeyAttrs
		origin, warns string
	}{
		{"unknown", pkcs11.KeyAttrs{}, "", ""},
		{"imported (pkcs11 import / SSH key)", pkcs11.KeyAttrs{Local: bp(false), Sensitive: bp(true), Extractable: bp(false)}, KeyOriginImported, ""},
		{"generated, never extractable", pkcs11.KeyAttrs{Local: bp(true), Sensitive: bp(true), NeverExtractable: bp(true), Extractable: bp(false)}, KeyOriginLocal, ""},
		{"generated, was extractable", pkcs11.KeyAttrs{Local: bp(true), NeverExtractable: bp(false)}, KeyOriginLocal + ", but was extractable at some point", ""},
		{"not sensitive", pkcs11.KeyAttrs{Local: bp(true), Sensitive: bp(false)}, KeyOriginLocal, "the private key is not CKA_SENSITIVE: the token reveals its value"},
		{"extractable", pkcs11.KeyAttrs{Sensitive: bp(true), Extractable: bp(true)}, "", "the private key is CKA_EXTRACTABLE: it can be exported (wrapped) from the token"},
	}
	for _, c := range cases {
		o, w := KeyOrigin(c.a)
		if o != c.origin || w != c.warns {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", c.name, o, w, c.origin, c.warns)
		}
	}
	if got := ProtectionSummary(ProtectionTPMSoftPIN, pkcs11.KeyAttrs{Local: bp(false)}); got != "TPM-bound key, PIN in software; key existed outside the token (imported)" {
		t.Errorf("ProtectionSummary imported: %q", got)
	}
	if got := ProtectionSummary(ProtectionHardwarePIN, pkcs11.KeyAttrs{Local: bp(true)}); got != "PIN in hardware" {
		t.Errorf("ProtectionSummary local: %q", got)
	}
}

// rc2 item 24 H: pin_mode none is informed about, never refused.
func TestPinNoneNotice(t *testing.T) {
	for _, mode := range []string{"prompt", "env", ""} {
		if got := PinNoneNotice(mode, ProtectionTPMSoftPIN); got != "" {
			t.Errorf("pin mode %q: unexpected notice %q", mode, got)
		}
	}
	cases := []struct {
		level ProtectionLevel
		has   []string
		not   []string
	}{
		{ProtectionTPMPIN, []string{"bound to this machine: protects against copying, not against someone using it"}, []string{"not machine-bound", "--pkcs11-pin-mode"}},
		{ProtectionTPMSoftPIN, []string{"ML-KEM seal is not machine-bound without a PIN", "--pkcs11-pin-mode prompt", "--pkcs11-pin-mode env"}, []string{"bound to this machine:"}},
		{ProtectionHardwarePIN, []string{"no PIN is asked", "touch"}, []string{"not machine-bound"}},
		{ProtectionSoftware, []string{"software token", "--pkcs11-pin-mode prompt"}, nil},
	}
	for _, c := range cases {
		got := PinNoneNotice("none", c.level)
		for _, h := range c.has {
			if !strings.Contains(got, h) {
				t.Errorf("%s: %q lacks %q", c.level, got, h)
			}
		}
		for _, n := range c.not {
			if strings.Contains(got, n) {
				t.Errorf("%s: %q must not say %q", c.level, got, n)
			}
		}
		if strings.Contains(got, "\n") {
			t.Errorf("%s: notice must be one line", c.level)
		}
	}
}

package keyprovider

// Protection level of a PKCS#11 token key (rc2 item 24 D), in one pure
// function so `pkcs11 list`, `status` and init/upgrade/rebind say the same
// thing:
//
//	level                              where
//	PIN in hardware                    smart card / YubiKey / HSM (hardware slot)
//	TPM-bound, PIN checked by TPM      a TPM module whose PIN is a TPM authValue
//	                                   (tpm2-pkcs11; wolfPKCS11 with item 24 B)
//	TPM-bound key, PIN in software     wolfPKCS11 TPM token (PIN hash + token key
//	                                   in software, files under ~/.nvolt/pkcs11)
//	software token                     SoftHSM, kryoptic, NSS softokn, or any slot
//	                                   that does not report CKF_HW_SLOT
//
// Which TPM level applies is a capability of the module (ModuleProtectionFor),
// a function of the module file and what its token reports; item 24 B plugs
// its patched module in there.
//
// Per key, CKA_LOCAL=false means the key was imported (`pkcs11 import`, incl.
// SSH keys): it existed outside the token, so a copy may exist elsewhere.

import (
	"path/filepath"
	"strings"

	"github.com/iluxav/nvolt/internal/pkcs11"
)

// ProtectionLevel is the user-facing protection level of a token.
type ProtectionLevel string

const (
	ProtectionHardwarePIN ProtectionLevel = "PIN in hardware"
	ProtectionTPMPIN      ProtectionLevel = "TPM-bound, PIN checked by TPM"
	ProtectionTPMSoftPIN  ProtectionLevel = "TPM-bound key, PIN in software"
	ProtectionSoftware    ProtectionLevel = "software token"
)

// AllProtectionLevels lists every ProtectionLevel (each needs a short tag in
// protectionTags, tags.go; TestAllProtectionLevelsComplete checks the list).
var AllProtectionLevels = []ProtectionLevel{
	ProtectionHardwarePIN,
	ProtectionTPMPIN,
	ProtectionTPMSoftPIN,
	ProtectionSoftware,
}

// ModuleProtection is what a module can do for the PIN.
type ModuleProtection struct {
	// TPMChecksPIN: the TPM enforces the PIN (authValue, dictionary-attack
	// lockout), so a copy of the token files does not allow offline guessing.
	TPMChecksPIN bool
}

// tpmSealedPINModels lists CK_TOKEN_INFO.model values of TPM modules whose
// token key is TPM-sealed with the PIN as authValue: the built-in wolfPKCS11
// with the item 24 B patch (build/pkcs11/patches/tpm-sealed-key.c).
var tpmSealedPINModels = []string{pkcs11.SealedWolfModel}

// ModuleProtectionFor returns the PIN capability of a TPM module from its
// file name and its token's CK_TOKEN_INFO.model. Non-TPM hardware returns the
// zero value (the TPM levels do not apply).
func ModuleProtectionFor(hw Hardware, module, tokenModel string) ModuleProtection {
	if hw != HardwareTPM {
		return ModuleProtection{}
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(module, `\`, "/")))
	if strings.Contains(base, "tpm2_pkcs11") || strings.Contains(base, "tpm2-pkcs11") {
		return ModuleProtection{TPMChecksPIN: true}
	}
	for _, m := range tpmSealedPINModels {
		if strings.EqualFold(strings.TrimSpace(tokenModel), m) {
			return ModuleProtection{TPMChecksPIN: true}
		}
	}
	return ModuleProtection{}
}

// softwareModule reports a module that is a software token by name.
func softwareModule(module string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(module, `\`, "/")))
	for _, n := range []string{"softhsm", "kryoptic", "softokn"} {
		if strings.Contains(base, n) {
			return true
		}
	}
	return false
}

// TokenProtectionInput is everything ClassifyTokenProtection looks at.
type TokenProtectionInput struct {
	Hardware Hardware
	Module   ModuleProtection
	// SoftwareModule: the module is a software token by name (SoftHSM...).
	SoftwareModule bool
	// HWSlot is the slot's CKF_HW_SLOT (nil: unknown).
	HWSlot *bool
}

// ClassifyTokenProtection is the protection level of a token (pure).
func ClassifyTokenProtection(in TokenProtectionInput) ProtectionLevel {
	switch in.Hardware {
	case HardwareTPM:
		if in.Module.TPMChecksPIN {
			return ProtectionTPMPIN
		}
		return ProtectionTPMSoftPIN
	case HardwarePIV, HardwareSecureEnclave:
		return ProtectionHardwarePIN
	case HardwareFile:
		return ProtectionSoftware
	}
	if in.SoftwareModule || in.HWSlot == nil || !*in.HWSlot {
		return ProtectionSoftware
	}
	return ProtectionHardwarePIN
}

// TokenProtection classifies tok on module (the tpm flag forces the TPM
// hardware, as for the built-in module).
func TokenProtection(module string, tok pkcs11.TokenListing, tpm bool) ProtectionLevel {
	hw := HardwareForModule(module, tok.Label)
	if tpm {
		hw = HardwareTPM
	}
	mp := ModuleProtectionFor(hw, module, tok.Model)
	// A store of the sealed module still on the legacy PIN scheme (p11/rc1,
	// not migrated yet) is checked in software until its migration.
	if tok.TokenFlags&pkcs11.CKF_USER_PIN_TO_BE_CHANGED != 0 && tok.Model == pkcs11.SealedWolfModel {
		mp.TPMChecksPIN = false
	}
	return ClassifyTokenProtection(TokenProtectionInput{
		Hardware:       hw,
		Module:         mp,
		SoftwareModule: softwareModule(module),
		HWSlot:         tok.HWSlot,
	})
}

// Key origin texts (KeyOrigin).
const (
	KeyOriginImported = "existed outside the token (imported)"
	KeyOriginLocal    = "made on the token"
)

// KeyOrigin describes where a key came from and whether its private value
// can leave the token, from its attributes: "" when nothing is known. The
// second value is a warning ("" if none).
func KeyOrigin(a pkcs11.KeyAttrs) (origin, warning string) {
	switch {
	case a.Local != nil && !*a.Local:
		origin = KeyOriginImported
	case a.Local != nil && *a.Local:
		origin = KeyOriginLocal
		if a.NeverExtractable != nil && !*a.NeverExtractable {
			origin += ", but was extractable at some point"
		}
	}
	switch {
	case a.Sensitive != nil && !*a.Sensitive:
		warning = "the private key is not CKA_SENSITIVE: the token reveals its value"
	case a.Extractable != nil && *a.Extractable:
		warning = "the private key is CKA_EXTRACTABLE: it can be exported (wrapped) from the token"
	}
	return origin, warning
}

// ProtectionSummary is the one-line text for a machine's key: the level,
// plus the key's origin when it was imported.
func ProtectionSummary(level ProtectionLevel, a pkcs11.KeyAttrs) string {
	s := string(level)
	if a.Local != nil && !*a.Local {
		s += "; key " + KeyOriginImported
	}
	return s
}

// PinNoneNotice is the informational line printed by init, upgrade and rebind
// for a PKCS#11 machine with pin_mode none (rc2 item 24 H). pin_mode none is
// never refused: unattended machines, login-less tokens and touch-only PIV
// keys need it, and refusing would push people to file keys, which are worse.
// It only says what the setting means on this token. "" for other pin modes.
func PinNoneNotice(pinMode string, level ProtectionLevel) string {
	if pinMode != "none" {
		return ""
	}
	const usePIN = "use a PIN (--pkcs11-pin-mode prompt) or --pkcs11-pin-mode env (NVOLT_PKCS11_PIN) if that matters here"
	switch level {
	case ProtectionTPMPIN:
		return "pin_mode none: the key is bound to this machine: protects against copying, not against someone using it"
	case ProtectionTPMSoftPIN:
		return "pin_mode none: the TPM key cannot be copied, but the ML-KEM seal is not machine-bound without a PIN " +
			"(the token's AES sealing key is protected by the PIN alone, so a copy of the token files opens it elsewhere); " + usePIN
	case ProtectionHardwarePIN:
		return "pin_mode none: no PIN is asked; whoever holds this token (and touches it, if it asks for a touch) can use the key"
	}
	return "pin_mode none: on a software token the key and the ML-KEM seal are protected only by file permissions; " + usePIN
}

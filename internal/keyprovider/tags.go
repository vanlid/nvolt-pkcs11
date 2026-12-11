package keyprovider

// Short protection tags (25.3): `[tpm, sw-pin, pq:tpm]` next to a machine in
// `status`, `machine list`, `vault show` and next to a token in `pkcs11 list`,
// so the protection can be read at a glance. The long "Protection:" sentence
// stays where it was. README "Protection tags" explains them.
//
//	tag        meaning
//	sw         software key: a file key (private_key.pem, an SSH key file)
//	           or a software token (SoftHSM...)
//	tpm        TPM-bound key (on this machine's own status / pkcs11 list:
//	           the TPM also checks the PIN)
//	sw-pin     with tpm: the PIN is checked in software (p11/rc1 store)
//	hw         PIN in hardware: YubiKey/PIV, Secure Enclave, HSM slot
//	p11        a PKCS#11 token whose kind its vault record does not tell
//	pq:<s>     hybrid machine (ML-KEM key), seed sealed by <s>: sw, keychain,
//	           tpm, fido2 (no pq tag: classical-only machine)

import (
	"strings"

	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/pkg/types"
)

// protectionTags is the short form of every ProtectionLevel.
var protectionTags = map[ProtectionLevel][]string{
	ProtectionSoftware:    {"sw"},
	ProtectionTPMSoftPIN:  {"tpm", "sw-pin"},
	ProtectionTPMPIN:      {"tpm"},
	ProtectionHardwarePIN: {"hw"},
}

// Tags that do not come from a ProtectionLevel.
const (
	// TagTPM is a TPM key seen only through a vault record: where the PIN
	// is checked is known only on that machine.
	TagTPM = "tpm"
	// TagPKCS11 is a PKCS#11 token whose kind the vault record does not
	// tell (only the token's CKF_HW_SLOT does).
	TagPKCS11 = "p11"
	// TagPQ marks a hybrid machine; PQTag adds the sealer.
	TagPQ = "pq"
)

// ProtectionTags returns the short tags of level (nil for an unknown level).
func ProtectionTags(level ProtectionLevel) []string {
	t := protectionTags[level]
	if t == nil {
		return nil
	}
	return append([]string(nil), t...)
}

// sealerTags shortens a pq sealer name for PQTag.
var sealerTags = map[string]string{
	SealerSoftware: "sw",
	SealerKeychain: "keychain",
	SealerTPM:      "tpm",
	SealerFIDO2:    "fido2",
}

// PQTag is "pq:<sealer>" for a machine with an ML-KEM key (a pq block, or
// key_source.pq_sealer, which is set only once a machine has one; "pq" when
// the sealer is not known), "" for a classical-only machine.
func PQTag(mi *types.MachineInfo) string {
	if mi == nil {
		return ""
	}
	sealer := ""
	if mi.PQ != nil {
		sealer = mi.PQ.Sealer
	}
	if sealer == "" && mi.KeySource != nil {
		sealer = mi.KeySource.PQSealer
	}
	if mi.PQ == nil && sealer == "" {
		return ""
	}
	if s, ok := sealerTags[sealer]; ok {
		return TagPQ + ":" + s
	}
	return TagPQ
}

// RecordProtectionTags returns the classical key's tags from a machine's key
// source alone, without its token (another machine's vault record): file
// keys and software tokens "sw", Secure Enclave and PIV "hw", a TPM "tpm"
// (where its PIN is checked only that machine can tell), any other PKCS#11
// token "p11".
func RecordProtectionTags(ks *types.KeySource) []string {
	if ks == nil {
		return ProtectionTags(ProtectionSoftware)
	}
	switch ks.Source {
	case types.KeySourceSecureEnclave:
		return ProtectionTags(ProtectionHardwarePIN)
	case sourcePKCS11:
	default:
		return ProtectionTags(ProtectionSoftware)
	}
	token, _, _ := ParsePKCS11URI(ks.URI)
	switch HardwareForModule(ks.Module, token) {
	case HardwareTPM:
		return []string{TagTPM}
	case HardwarePIV:
		return ProtectionTags(ProtectionHardwarePIN)
	}
	if softwareModule(ks.Module) {
		return ProtectionTags(ProtectionSoftware)
	}
	return []string{TagPKCS11}
}

// MachineTags is a machine's full tag list: level's tags when the token was
// read (this machine), else the tags from its record, then the pq tag.
func MachineTags(mi *types.MachineInfo, level ProtectionLevel) []string {
	tags := ProtectionTags(level)
	if tags == nil {
		var ks *types.KeySource
		if mi != nil {
			ks = mi.KeySource
		}
		tags = RecordProtectionTags(ks)
	}
	if pq := PQTag(mi); pq != "" {
		tags = append(tags, pq)
	}
	return tags
}

// TokenTags is the tag text of a token in `pkcs11 list`.
func TokenTags(module string, tok pkcs11.TokenListing, tpm bool) string {
	return FormatTags(ProtectionTags(TokenProtection(module, tok, tpm)))
}

// FormatTags renders tags as "[a, b]" ("" for none).
func FormatTags(tags []string) string {
	if len(tags) == 0 {
		return ""
	}
	return "[" + strings.Join(tags, ", ") + "]"
}

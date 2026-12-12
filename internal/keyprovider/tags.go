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
//	           tpm, fido2, strongbox (no pq tag: classical-only machine)
//
// The record-only part (other machines, the apps) is pkg/core/keytags.

import (
	"strings"

	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/pkg/core/keytags"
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
	TagTPM = keytags.TPM
	// TagPKCS11 is a PKCS#11 token whose kind the vault record does not
	// tell (only the token's CKF_HW_SLOT does).
	TagPKCS11 = keytags.PKCS11
	// TagPQ marks a hybrid machine; PQTag adds the sealer.
	TagPQ = keytags.PQ
)

// ProtectionTags returns the short tags of level (nil for an unknown level).
func ProtectionTags(level ProtectionLevel) []string {
	t := protectionTags[level]
	if t == nil {
		return nil
	}
	return append([]string(nil), t...)
}

// PQTag is "pq:<sealer>" for a machine with an ML-KEM key, "" for a
// classical-only machine (keytags.PQTag).
func PQTag(mi *types.MachineInfo) string { return keytags.PQTag(mi) }

// RecordProtectionTags returns the classical key's tags from a machine's key
// source alone, without its token (keytags.KeySourceTags).
func RecordProtectionTags(ks *types.KeySource) []string { return keytags.KeySourceTags(ks) }

// MachineTags is a machine's full tag list: level's tags when the token was
// read (this machine), else the tags from its record (keytags.RecordTags,
// which also knows the apps' records), then the pq tag.
func MachineTags(mi *types.MachineInfo, level ProtectionLevel) []string {
	tags := ProtectionTags(level)
	if tags == nil {
		tags = keytags.ClassicalTags(mi)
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

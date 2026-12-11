// Package keytags reads a machine's protection tags from its vault record
// alone (25.3): what the CLI's `machine list` / `vault show` and the apps'
// Machines and Access rows show for any machine. Pure, so the phone core can
// use it without the PKCS#11 / TPM / FIDO2 code. internal/keyprovider adds
// the tags of this machine's own token (where the PIN is checked) on top.
//
//	tag        meaning
//	sw         software key: a file key (private_key.pem, an SSH key file)
//	           or a software token (SoftHSM...)
//	tpm        TPM-bound key
//	sw-pin     with tpm: the PIN is checked in software (only this machine's
//	           own status can tell)
//	hw         key in hardware that checks the PIN or biometric: YubiKey/PIV,
//	           Secure Enclave (Mac, iPhone/iPad), Android StrongBox, HSM slot
//	p11        a PKCS#11 token whose kind its vault record does not tell
//	pq:<s>     hybrid machine (ML-KEM key), seed sealed by <s>: sw, keychain,
//	           tpm, fido2, strongbox (no pq tag: classical-only machine)
package keytags

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/iluxav/nvolt/pkg/types"
)

// The tags.
const (
	SW    = "sw"
	TPM   = "tpm"
	SWPIN = "sw-pin"
	HW    = "hw"
	// PKCS11 is a PKCS#11 token whose kind the vault record does not tell
	// (only the token's CKF_HW_SLOT does).
	PKCS11 = "p11"
	// PQ marks a hybrid machine; PQTag adds the sealer.
	PQ = "pq"
)

// Sealer names as records carry them (pq.sealer, key_source.pq_sealer).
const (
	SealerSoftware  = "software"
	SealerKeychain  = "keychain"
	SealerTPM       = "tpm"
	SealerFIDO2     = "fido2"
	SealerStrongBox = "strongbox" // the Android app (pkg/mobile Sealer.Name)
)

// Key sources as records carry them (key_source.source).
const SourcePKCS11 = "pkcs11"

// Module kinds (ModuleKind).
const (
	ModuleTPM   = "tpm"
	ModulePIV   = "piv"
	ModuleToken = "token"
)

// sealerTags shortens a pq sealer name for PQTag.
var sealerTags = map[string]string{
	SealerSoftware:  "sw",
	SealerKeychain:  "keychain",
	SealerTPM:       "tpm",
	SealerFIDO2:     "fido2",
	SealerStrongBox: "strongbox",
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
		return PQ + ":" + s
	}
	return PQ
}

// KeySourceTags returns the classical key's tags from a key source alone:
// file keys and software tokens "sw", Secure Enclave and PIV "hw", a TPM
// "tpm" (where its PIN is checked only that machine can tell), any other
// PKCS#11 token "p11". nil (an upstream record) is "sw".
func KeySourceTags(ks *types.KeySource) []string {
	if ks == nil {
		return []string{SW}
	}
	switch ks.Source {
	case types.KeySourceSecureEnclave:
		return []string{HW}
	case SourcePKCS11:
	default:
		return []string{SW}
	}
	token, _, _ := ParsePKCS11URI(ks.URI)
	switch ModuleKind(ks.Module, token) {
	case ModuleTPM:
		return []string{TPM}
	case ModulePIV:
		return []string{HW}
	}
	if SoftwareModule(ks.Module) {
		return []string{SW}
	}
	return []string{PKCS11}
}

// ClassicalTags is KeySourceTags plus the apps' records: the apps write no
// key_source, and their sealer tells the phone (iPhone/iPad: Secure Enclave
// key, "keychain" sealer; Android: StrongBox key, "strongbox" sealer), both
// "hw". A CLI machine always has a key_source when its sealer is keychain
// (Mac Secure Enclave), so the two cannot be confused.
func ClassicalTags(mi *types.MachineInfo) []string {
	if mi != nil && mi.KeySource == nil && mi.PQ != nil {
		switch mi.PQ.Sealer {
		case SealerKeychain, SealerStrongBox:
			return []string{HW}
		}
	}
	var ks *types.KeySource
	if mi != nil {
		ks = mi.KeySource
	}
	return KeySourceTags(ks)
}

// RecordTags is a machine's full tag list from its record: ClassicalTags,
// then the pq tag.
func RecordTags(mi *types.MachineInfo) []string {
	tags := ClassicalTags(mi)
	if pq := PQTag(mi); pq != "" {
		tags = append(tags, pq)
	}
	return tags
}

// ModuleKind classifies a PKCS#11 module/token: the built-in or a
// wolfPKCS11/TPM-named module, or a token labelled "wolfPKCS11", is the TPM;
// OpenSC or ykcs11 with a PIV token is PIV; everything else (SoftHSM, HSMs,
// OpenPGP cards) is a generic token.
func ModuleKind(module, tokenLabel string) string {
	mod := strings.ToLower(module)
	base := moduleBase(module)
	switch {
	case mod == "embedded" || mod == "builtin" || strings.Contains(base, "wolf") || strings.Contains(base, "tpm"):
		return ModuleTPM
	case strings.EqualFold(strings.TrimSpace(tokenLabel), "wolfPKCS11"):
		// wolfPKCS11's TPM slot label: a module loaded under another file
		// name (e.g. a copied module.bin) is still the TPM. pqvolt only ships
		// wolfPKCS11 built for the TPM.
		return ModuleTPM
	case strings.Contains(base, "ykcs11"):
		return ModulePIV
	case strings.Contains(base, "opensc") && strings.Contains(strings.ToUpper(tokenLabel), "PIV"):
		return ModulePIV
	}
	return ModuleToken
}

// SoftwareModule reports whether module is a software token by name
// (SoftHSM, kryoptic, NSS softokn).
func SoftwareModule(module string) bool {
	base := moduleBase(module)
	for _, n := range []string{"softhsm", "kryoptic", "softokn"} {
		if strings.Contains(base, n) {
			return true
		}
	}
	return false
}

// moduleBase is the module file's base name, lower case (Windows paths too).
func moduleBase(module string) string {
	return strings.ToLower(filepath.Base(strings.ReplaceAll(module, `\`, "/")))
}

// ParsePKCS11URI is a minimal RFC7512 parser extracting the token label and
// the percent-decoded key id. It intentionally supports only the attributes
// nvolt needs (token, id) and adds no dependency.
func ParsePKCS11URI(uri string) (token string, id []byte, err error) {
	rest, ok := strings.CutPrefix(uri, "pkcs11:")
	if !ok {
		return "", nil, fmt.Errorf("not a pkcs11 URI: %q", uri)
	}
	for _, part := range strings.Split(rest, ";") {
		key, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch key {
		case "token":
			token, err = url.PathUnescape(val)
			if err != nil {
				return "", nil, fmt.Errorf("pkcs11 URI token=: %w", err)
			}
		case "id":
			dec, derr := url.PathUnescape(val)
			if derr != nil {
				return "", nil, fmt.Errorf("pkcs11 URI id=: %w", derr)
			}
			id = []byte(dec)
		}
	}
	if token == "" {
		return "", nil, fmt.Errorf("pkcs11 URI missing token=: %q", uri)
	}
	if len(id) == 0 {
		return "", nil, fmt.Errorf("pkcs11 URI missing id=: %q", uri)
	}
	return token, id, nil
}

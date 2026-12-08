package keyprovider

// Hardware capability tables (rc2 item 20B), in one place: which machine key
// types each key source's hardware can hold and use, the default type for
// NEW keys, and the refusal reasons for everything else. pqvolt never
// changes a key that is already there: it picks the scheme from the key's
// type (keytype.SchemeFor) and refuses, with the reason, what the hardware
// cannot do.
//
//	hardware                      key types                        new keys (pkcs11 generate)
//	file (software key)           RSA 2048-4096 (up to 8192),      -
//	                              P-256, P-384, P-521, X25519
//	TPM (wolfPKCS11 2.2)          RSA, P-256, P-384                P-256 (RSA-2048 without ECDH)
//	YubiKey / OpenSC PIV          RSA, P-256, P-384                P-256, made with ykman (pqvolt
//	                              (no P-521; X25519/Ed25519 only    never generates on a PIV card)
//	                              on fw 5.7+ and not via OpenSC)
//	Secure Enclave                P-256                            P-256
//	other PKCS#11 tokens          RSA, P-256, P-384, P-521         RSA-2048
//
// The ML-KEM seed's sealer (machine upgrade --sealer auto, sealer_choice.go)
// is hardware-limited too: tpm needs a token that holds AES-GCM keys; a PIV
// card (YubiKey) cannot, so its seed is sealed by the key's FIDO2
// application (fido2: Windows webauthn.dll, macOS/Linux libfido2, rc2 item
// 29; byte-compatible, so a seed sealed on one OS opens on the others).
//
// On a PKCS#11 token the table is intersected with what the module reports
// (C_GetMechanismInfo for CKM_ECDH1_DERIVE, CKM_EC_KEY_PAIR_GEN,
// CKM_RSA_PKCS_KEY_PAIR_GEN; pkcs11.TokenListing.Mechs). A module that cannot
// tell keeps the table.

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/pkg/core/keytype"
)

// Hardware is the hardware family behind a machine key.
type Hardware string

const (
	HardwareFile          Hardware = "file"
	HardwareTPM           Hardware = "tpm"
	HardwarePIV           Hardware = "piv"
	HardwareSecureEnclave Hardware = "secure-enclave"
	HardwareToken         Hardware = "pkcs11"
)

// Capability is one row of the table.
type Capability struct {
	Hardware Hardware
	Name     string
	// KeyTypes are the machine key types this hardware can use.
	KeyTypes []string
	// Generate lists the `pkcs11 generate --key-type` values the table
	// allows (before the module's mechanism limits), in display order.
	Generate []string
	// Default is the key type for NEW keys when the module allows it.
	Default string
	// Fallback is the default when the module cannot do Default.
	Fallback string
}

var capabilities = map[Hardware]Capability{
	HardwareFile: {
		Hardware: HardwareFile, Name: "file key (software)",
		KeyTypes: []string{keytype.RSA, keytype.P256, keytype.P384, keytype.P521, keytype.X25519},
	},
	HardwareTPM: {
		Hardware: HardwareTPM, Name: "TPM (wolfPKCS11 2.2)",
		KeyTypes: []string{keytype.RSA, keytype.P256, keytype.P384},
		Generate: []string{"rsa2048", "rsa3072", "rsa4096", "p256", "p384"},
		Default:  "p256", Fallback: "rsa2048",
	},
	HardwarePIV: {
		Hardware: HardwarePIV, Name: "YubiKey / OpenSC PIV",
		KeyTypes: []string{keytype.RSA, keytype.P256, keytype.P384},
		Generate: []string{"rsa2048", "p256", "p384"},
		Default:  "p256", Fallback: "rsa2048",
	},
	HardwareSecureEnclave: {
		Hardware: HardwareSecureEnclave, Name: "Secure Enclave",
		KeyTypes: []string{keytype.P256},
		Default:  "p256",
	},
	HardwareToken: {
		Hardware: HardwareToken, Name: "PKCS#11 token",
		KeyTypes: []string{keytype.RSA, keytype.P256, keytype.P384, keytype.P521},
		Generate: []string{"rsa2048", "rsa3072", "rsa4096", "p256", "p384", "p521"},
		Default:  "rsa2048", Fallback: "rsa2048",
	},
}

// CapabilityFor returns the table row for hw (the generic token row for an
// unknown value).
func CapabilityFor(hw Hardware) Capability {
	if c, ok := capabilities[hw]; ok {
		return c
	}
	return capabilities[HardwareToken]
}

// CapabilitySummary is the table as one line per hardware, for docs/tests.
func CapabilitySummary() string {
	var b strings.Builder
	for _, hw := range []Hardware{HardwareFile, HardwareTPM, HardwarePIV, HardwareSecureEnclave, HardwareToken} {
		c := capabilities[hw]
		names := make([]string, len(c.KeyTypes))
		for i, kt := range c.KeyTypes {
			names[i] = keyTypeName(kt)
		}
		fmt.Fprintf(&b, "%s: %s", c.Name, strings.Join(names, ", "))
		if c.Default != "" {
			fmt.Fprintf(&b, " (new keys: %s)", c.Default)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// HardwareForModule classifies a PKCS#11 module/token: the built-in or a
// wolfPKCS11/TPM-named module, or a token labelled "wolfPKCS11", is the TPM; OpenSC or ykcs11 with a PIV token
// is PIV; everything else (SoftHSM, HSMs, OpenPGP cards) is a generic token.
func HardwareForModule(module, tokenLabel string) Hardware {
	mod := strings.ToLower(module)
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(module, `\`, "/")))
	switch {
	case mod == "embedded" || mod == "builtin" || strings.Contains(base, "wolf") || strings.Contains(base, "tpm"):
		return HardwareTPM
	case strings.EqualFold(strings.TrimSpace(tokenLabel), "wolfPKCS11"):
		// wolfPKCS11's TPM slot label: a module loaded under another file
		// name (e.g. a copied module.bin) is still the TPM. pqvolt only ships
		// wolfPKCS11 built for the TPM.
		return HardwareTPM
	case strings.Contains(base, "ykcs11"):
		return HardwarePIV
	case strings.Contains(base, "opensc") && strings.Contains(strings.ToUpper(tokenLabel), "PIV"):
		return HardwarePIV
	}
	return HardwareToken
}

// RefusePIVGenerate returns an error when tok may be a PIV card (YubiKey),
// on which pqvolt never generates keys: OpenSC does not show a PIV slot's
// key without a certificate, so a slot (or a whole card) that looks empty
// may hold a key that a generate would overwrite. Decided by the token, not
// only by the module path (a YubiKey behind p11-kit-proxy or a renamed
// module): any of label, manufacturer or model containing "PIV", "Yubico" or
// "YubiKey" (case-insensitive), or an OpenSC/ykcs11 module.
func RefusePIVGenerate(module string, tok pkcs11.TokenIdentity) error {
	if !IsPIVToken(module, tok) {
		return nil
	}
	return fmt.Errorf("pqvolt does not generate keys on a PIV card or YubiKey (token %q, %s %s): a slot that looks empty may hold a key. "+
		"Run 'ykman piv info', pick an empty slot and use 'ykman piv keys generate --algorithm ECCP256 <slot> pub.pem' "+
		"plus 'ykman piv certificates generate --subject \"CN=pqvolt\" <slot> pub.pem' (see 'pqvolt pkcs11 list')",
		tok.Label, tok.Manufacturer, tok.Model)
}

// IsPIVToken reports whether tok may be a PIV card or YubiKey (the rule of
// RefusePIVGenerate): any of label, manufacturer or model containing "PIV",
// "Yubico" or "YubiKey" (case-insensitive), or an OpenSC/ykcs11 module.
// pqvolt never generates or destroys anything on such a token (rc2 item 26:
// `machine forget` only removes its local references to it). Pass only the
// label when nothing else is known (before a session): the module rule still
// applies.
func IsPIVToken(module string, tok pkcs11.TokenIdentity) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(module, `\`, "/")))
	if HardwareForModule(module, tok.Label) == HardwarePIV ||
		strings.Contains(base, "ykcs11") || strings.Contains(base, "opensc") {
		return true
	}
	for _, f := range []string{tok.Label, tok.Manufacturer, tok.Model} {
		f = strings.ToLower(f)
		if strings.Contains(f, "piv") || strings.Contains(f, "yubico") || strings.Contains(f, "yubikey") {
			return true
		}
	}
	return false
}

// TokenMechs is what a token's module reported (pkcs11.TokenListing.Mechs).
// nil or Probed=false: unknown, the table alone decides.
type TokenMechs struct {
	Probed bool
	Info   map[uintptr]pkcs11.MechInfo
}

// MechsOf wraps a token listing's mechanism probe.
func MechsOf(t pkcs11.TokenListing) *TokenMechs {
	return &TokenMechs{Probed: t.MechsProbed, Info: t.Mechs}
}

func (m *TokenMechs) known() bool { return m != nil && m.Probed }

// maxBits returns the mechanism's max key size in bits, and whether the
// module offers it. EC sizes some modules report in bytes (32/48/66) are
// converted.
func (m *TokenMechs) maxBits(mech uintptr, ec bool) (int, bool) {
	mi, ok := m.Info[mech]
	if !ok {
		return 0, false
	}
	n := int(mi.MaxKeySize)
	if ec && n > 0 && n < 128 {
		n *= 8
	}
	return n, true
}

func keyTypeName(kt string) string {
	switch kt {
	case keytype.RSA, "":
		return "RSA"
	case keytype.P256:
		return "P-256"
	case keytype.P384:
		return "P-384"
	case keytype.P521:
		return "P-521"
	case keytype.X25519:
		return "X25519"
	case "ed25519":
		return "Ed25519"
	}
	return kt
}

const tokenUseInstead = "use an EC P-256/P-384 or RSA key"

// refusal is the reason hw cannot use a key of type kt ("" when the table
// allows it). Key-type-level problems (too small RSA, unknown curves) come
// from keytype; this adds the hardware reasons.
func refusal(hw Hardware, kt string) string {
	c := CapabilityFor(hw)
	for _, ok := range c.KeyTypes {
		if ok == kt {
			return ""
		}
	}
	switch kt {
	case "ed25519", "ed448":
		if hw == HardwarePIV {
			return "Ed25519 is signature-only, and Ed25519/X25519 on a YubiKey need firmware 5.7+ and OpenSC support that pqvolt " +
				"cannot rely on; " + tokenUseInstead + " (ykman piv keys generate --algorithm ECCP256)"
		}
		return "Ed25519 keys are signature-only (pqvolt needs a key that can decrypt or do ECDH); " + useInsteadFor(hw)
	case keytype.X25519, "x448":
		switch hw {
		case HardwareTPM:
			return "TPMs do not support X25519 (Curve25519 is not a TPM 2.0 curve); " + tokenUseInstead
		case HardwarePIV:
			return "X25519 on a YubiKey needs firmware 5.7+ and OpenSC support for it, which pqvolt cannot rely on; " +
				tokenUseInstead + " (ykman piv keys generate --algorithm ECCP256)"
		case HardwareSecureEnclave:
			return "the Secure Enclave only holds P-256 keys"
		}
		return "X25519 keys on PKCS#11 tokens are not supported by pqvolt (token X25519/CKK_EC_MONTGOMERY support is not reliable); " + tokenUseInstead
	case keytype.P521:
		switch hw {
		case HardwareTPM:
			return "EC P-521 keys are not used on a TPM: TPMs (TCG PC Client profile) provide P-256 and P-384, not P-521; " + tokenUseInstead
		case HardwarePIV:
			return "EC P-521 is not available on a YubiKey/PIV card (PIV defines P-256 and P-384 only); " + tokenUseInstead
		}
	}
	if hw == HardwareSecureEnclave {
		return "the Secure Enclave only holds P-256 keys"
	}
	return fmt.Sprintf("%s keys are not supported on %s; %s", keyTypeName(kt), c.Name, useInsteadFor(hw))
}

func useInsteadFor(hw Hardware) string {
	if hw == HardwareFile {
		return "use an X25519, RSA (2048/3072/4096) or EC P-256/P-384/P-521 key"
	}
	return tokenUseInstead
}

// CheckKey decides whether a key of type kt (keytype names; "" = RSA) with
// bits can be used on hw, given the module's mechanisms (nil = unknown).
// It returns the hybrid scheme (keytype.SchemeFor), or an error whose text
// is the reason.
func CheckKey(hw Hardware, kt string, bits int, m *TokenMechs) (string, error) {
	if kt == "" {
		kt = keytype.RSA
	}
	switch kt {
	case keytype.RSA:
		if bits > 0 && bits < keytype.MinRSABits {
			return "", fmt.Errorf("RSA-%d is too small (pqvolt needs at least %d bits)", bits, keytype.MinRSABits)
		}
		if bits > keytype.MaxRSABits {
			return "", fmt.Errorf("RSA-%d is too large (pqvolt supports at most %d bits)", bits, keytype.MaxRSABits)
		}
	case pkcs11.KeyTypeECHidden:
		// The TPM token hides EC curves until login; EnrollKey re-checks
		// the real curve after login.
		return "p256-ecdh/p384-ecdh (curve shown after login)", nil
	case keytype.P256, keytype.P384, keytype.P521, keytype.X25519, "ed25519", "ed448", "x448":
	case "secp256k1":
		return "", fmt.Errorf("EC curve secp256k1 is not supported: %s", useInsteadFor(hw))
	case "ec":
		return "", fmt.Errorf("this EC curve is not supported: %s", useInsteadFor(hw))
	default:
		return "", fmt.Errorf("this key type is not supported: %s", useInsteadFor(hw))
	}
	if r := refusal(hw, kt); r != "" {
		return "", fmt.Errorf("%s", r)
	}
	if c, ok := pkcs11.CurveByKeyType(kt); ok && hw != HardwareFile && hw != HardwareSecureEnclave && m.known() {
		max, has := m.maxBits(pkcs11.CKM_ECDH1_DERIVE, true)
		fl := m.Info[pkcs11.CKM_ECDH1_DERIVE].Flags
		if !has || (fl != 0 && fl&pkcs11.CKF_DERIVE == 0) {
			return "", fmt.Errorf("this token's PKCS#11 module does not offer ECDH (CKM_ECDH1_DERIVE), so pqvolt cannot use its EC keys; use an RSA key")
		}
		if max > 0 && max < c.Bits {
			return "", fmt.Errorf("this token's ECDH supports keys up to %d bits, not %s; use a smaller curve or an RSA key", max, c.Name)
		}
	}
	return keytype.SchemeFor(kt)
}

// GenKeyType is a `pkcs11 generate --key-type` value.
type GenKeyType struct {
	Name    string // rsa2048, ..., p256, ...
	KeyType string // keytype name
	Bits    int
}

var genKeyTypes = map[string]GenKeyType{
	"rsa2048": {"rsa2048", keytype.RSA, 2048},
	"rsa3072": {"rsa3072", keytype.RSA, 3072},
	"rsa4096": {"rsa4096", keytype.RSA, 4096},
	"p256":    {"p256", keytype.P256, 256},
	"p384":    {"p384", keytype.P384, 384},
	"p521":    {"p521", keytype.P521, 521},
}

// ParseGenKeyType parses a --key-type value.
func ParseGenKeyType(s string) (GenKeyType, error) {
	g, ok := genKeyTypes[strings.ToLower(s)]
	if !ok {
		return GenKeyType{}, fmt.Errorf("unknown --key-type %q (rsa2048, rsa3072, rsa4096, p256, p384 or p521)", s)
	}
	return g, nil
}

// genAllowed reports whether the module allows generating g ("" reason) on
// hw; the table must list it too.
func genAllowed(hw Hardware, g GenKeyType, m *TokenMechs) string {
	c := CapabilityFor(hw)
	listed := false
	for _, n := range c.Generate {
		listed = listed || n == g.Name
	}
	if !listed {
		if r := refusal(hw, g.KeyType); r != "" {
			return r
		}
		return fmt.Sprintf("%s keys are not generated on %s", g.Name, c.Name)
	}
	if g.KeyType == keytype.RSA {
		if !m.known() {
			// Unknown module: RSA-4096 only where the table promises it
			// without a probe (not on a TPM, most of which stop at 2048/3072).
			if g.Bits == 4096 && hw == HardwareTPM {
				return "this TPM's module did not report RSA-4096 key generation"
			}
			return ""
		}
		max, has := m.maxBits(pkcs11.CKM_RSA_PKCS_KEY_PAIR_GEN, false)
		if !has {
			return "this token's module does not offer RSA key generation (CKM_RSA_PKCS_KEY_PAIR_GEN)"
		}
		if max > 0 && max < g.Bits {
			return fmt.Sprintf("this token generates RSA keys up to %d bits", max)
		}
		return ""
	}
	if _, err := CheckKey(hw, g.KeyType, g.Bits, m); err != nil {
		return err.Error()
	}
	if m.known() {
		max, has := m.maxBits(pkcs11.CKM_EC_KEY_PAIR_GEN, true)
		if !has {
			return "this token's module does not offer EC key generation (CKM_EC_KEY_PAIR_GEN)"
		}
		if max > 0 && max < g.Bits {
			return fmt.Sprintf("this token generates EC keys up to %d bits", max)
		}
	}
	return ""
}

// GenerateChoices returns the --key-type values hw's table and module allow.
func GenerateChoices(hw Hardware, m *TokenMechs) []GenKeyType {
	var out []GenKeyType
	for _, n := range CapabilityFor(hw).Generate {
		g := genKeyTypes[n]
		if genAllowed(hw, g, m) == "" {
			out = append(out, g)
		}
	}
	return out
}

// CheckGenerate returns why g cannot be generated on hw (nil: it can).
func CheckGenerate(hw Hardware, g GenKeyType, m *TokenMechs) error {
	if r := genAllowed(hw, g, m); r != "" {
		var names []string
		for _, c := range GenerateChoices(hw, m) {
			names = append(names, c.Name)
		}
		return fmt.Errorf("--key-type %s: %s (this token allows: %s)", g.Name, r, strings.Join(names, ", "))
	}
	return nil
}

// GenKeyTypeDesc renders a --key-type value for messages: "EC P-256",
// "RSA-2048".
func GenKeyTypeDesc(name string) string {
	g, ok := genKeyTypes[name]
	if !ok {
		return name
	}
	if g.KeyType == keytype.RSA {
		return fmt.Sprintf("RSA-%d", g.Bits)
	}
	return "EC " + keyTypeName(g.KeyType)
}

// DefaultNewKeyType is the --key-type default for a new key on hw: the
// table's default (P-256 on TPM and PIV) when the module allows it, else the
// fallback (RSA-2048).
func DefaultNewKeyType(hw Hardware, m *TokenMechs) string {
	c := CapabilityFor(hw)
	if c.Default != "" && genAllowed(hw, genKeyTypes[c.Default], m) == "" {
		return c.Default
	}
	if c.Fallback != "" {
		return c.Fallback
	}
	return c.Default
}

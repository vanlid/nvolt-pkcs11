package cli

import (
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/pkcs11"
)

// This file is the `pkcs11 list` renderer: a pure function from
// pkcs11ListView to text, so the layout and the hints are tested with golden
// files and no hardware (testdata/pkcs11-list/*.golden). Collecting the view
// (opening modules) lives in pkcs11.go, which only builds with PKCS#11.

// moduleKind decides which hints apply to a module's tokens.
type moduleKind int

const (
	moduleOther  moduleKind = iota // SoftHSM, p11-kit, ...: generic generate hint
	moduleTPM                      // the built-in wolfPKCS11 TPM module
	moduleOpenSC                   // OpenSC: YubiKey PIV and other smart cards
)

// pkcs11ListView is everything `pkcs11 list` prints.
type pkcs11ListView struct {
	// Env holds the config-dir variables that are set, in print order
	// (NVOLT_CONFIG, PQVOLT_CONFIG).
	Env []envVar
	// Current is the token key this machine's config uses (nil: software
	// key, no machine yet, or no PKCS#11 key source).
	Current *currentPKCS11Key
	Modules []moduleView
	// Verbose adds key labels, fingerprints and the discovery source.
	Verbose bool
}

type envVar struct{ Name, Value string }

type currentPKCS11Key struct {
	Module string // as stored: a path or "embedded"
	Token  string
	ID     []byte
}

type moduleView struct {
	Kind    moduleKind
	Name    string // short name, e.g. "OpenSC"; ignored for the TPM
	Path    string // full module path, or "embedded"
	Source  string // how it was found (verbose only)
	TPMInfo string // TPM manufacturer/firmware line from the module, if any
	Err     string // listing failed
	Tokens  []pkcs11.TokenListing
}

// moduleKindOf classifies a module by its path / discovery source.
// "embedded" is the module inside a tpm_embed binary, "builtin" the one
// linked into a tpm_static binary (pqvolt-linux-*-tpm-static).
func moduleKindOf(path, source string) moduleKind {
	if path == "embedded" || source == "embedded" || path == "builtin" || source == "builtin" {
		return moduleTPM
	}
	if strings.Contains(strings.ToLower(filepath.Base(path)), "opensc") {
		return moduleOpenSC
	}
	return moduleOther
}

func (m moduleView) heading() string {
	switch m.Kind {
	case moduleTPM:
		return "built-in TPM (wolfPKCS11)"
	case moduleOpenSC:
		return "OpenSC (YubiKey, smart cards)"
	}
	if m.Name != "" {
		return m.Name
	}
	return filepath.Base(m.Path)
}

// renderPKCS11List writes the whole listing.
func renderPKCS11List(w io.Writer, v pkcs11ListView) {
	for _, e := range v.Env {
		fmt.Fprintf(w, "%s=%s\n", e.Name, e.Value)
	}
	if len(v.Env) > 0 {
		fmt.Fprintln(w)
	}
	if len(v.Modules) == 0 {
		fmt.Fprintln(w, "No PKCS#11 modules found (looked in common install locations); pass --pkcs11-module <path> or set NVOLT_PKCS11_MODULE")
		return
	}
	for i, m := range v.Modules {
		if i > 0 {
			fmt.Fprintln(w)
		}
		renderModuleHeading(w, m, v.Verbose)
		renderModuleBody(w, m, v)
	}
}

func renderModuleHeading(w io.Writer, m moduleView, verbose bool) {
	fmt.Fprintf(w, "Module: %s\n", m.heading())
	switch {
	case m.Kind == moduleTPM && m.Path == "builtin":
		fmt.Fprintln(w, "  Path:  builtin (linked into this pqvolt binary; no --pkcs11-module needed)")
	case m.Kind == moduleTPM:
		fmt.Fprintln(w, "  Path:  embedded (compiled into pqvolt; --pkcs11-module embedded)")
	default:
		fmt.Fprintf(w, "  Path:  %s\n", m.Path)
	}
	if verbose && m.Source != "" {
		fmt.Fprintf(w, "  Found: %s\n", m.Source)
	}
}

func renderModuleBody(w io.Writer, m moduleView, v pkcs11ListView) {
	if m.TPMInfo != "" {
		fmt.Fprintf(w, "  TPM:   %s\n", m.TPMInfo)
	}
	if m.Err != "" {
		fmt.Fprintf(w, "  Could not list this module: %s\n", m.Err)
		return
	}
	if len(m.Tokens) == 0 {
		fmt.Fprintln(w, "  No token found (card not inserted, or the module has no slots)")
		return
	}
	labels := map[string]int{}
	for _, tok := range m.Tokens {
		labels[tok.Label]++
	}
	for _, tok := range m.Tokens {
		renderToken(w, m, tok, v)
		if n := labels[tok.Label]; n > 1 {
			fmt.Fprintf(w, "    warning: %d connected tokens are labelled %q; pqvolt names a token by its label and refuses to guess:\n", n, tok.Label)
			fmt.Fprintln(w, "      connect only the one you mean, or give one of them another label with its own tool")
		}
	}
}

func renderToken(w io.Writer, m moduleView, tok pkcs11.TokenListing, v pkcs11ListView) {
	cur := v.Current
	usesToken := cur != nil && sameModule(cur.Module, m.Path) && cur.Token == tok.Label
	marker := ""
	if usesToken {
		marker = "   <- used by this machine"
	}
	fmt.Fprintf(w, "  Token: %s%s\n", tok.Label, marker)
	level := keyprovider.TokenProtection(m.Path, tok, m.Kind == moduleTPM)
	fmt.Fprintf(w, "    Protection: %s %s\n", keyprovider.FormatTags(keyprovider.ProtectionTags(level)), level)

	usable := 0
	for _, k := range tok.Keys {
		line := fmt.Sprintf("    %s  id %s", k.Describe(), hex.EncodeToString(k.ID))
		if slot := pivSlot(m, tok, k.ID); slot != "" {
			line += " (PIV slot " + slot + ")"
		}
		if usesToken && string(cur.ID) == string(k.ID) {
			line += "   <- this machine's key"
		}
		fmt.Fprintln(w, line)
		if scheme, reason := keyVerdict(m, tok, k); reason == "" {
			usable++
			fmt.Fprintf(w, "      usable by pqvolt: yes (%s)\n", scheme)
		} else {
			fmt.Fprintf(w, "      usable by pqvolt: no (%s)\n", reason)
		}
		if origin, warning := keyprovider.KeyOrigin(k.Attrs); origin != "" || warning != "" {
			if origin != "" {
				fmt.Fprintf(w, "      key: %s\n", origin)
			}
			if warning != "" {
				fmt.Fprintf(w, "      warning: %s\n", warning)
			}
		}
		if v.Verbose {
			if k.Label != "" {
				fmt.Fprintf(w, "      Label: %s\n", k.Label)
			}
			if k.Fingerprint != "" {
				fmt.Fprintf(w, "      Fingerprint: %s\n", k.Fingerprint)
			}
		}
	}
	if usable > 0 {
		return
	}
	switch slots, known := pivSlotsInUse(m, tok); {
	case len(tok.Keys) > 0:
		fmt.Fprintln(w, "    no key pqvolt can use yet")
	case known && len(slots) > 0:
		fmt.Fprintf(w, "    no key pqvolt can use yet (PIV slot %s holds another key or certificate)\n", strings.Join(slots, ", "))
	default:
		fmt.Fprintln(w, "    no key yet")
	}
	renderNoKeyHint(w, m, tok)
}

// keyVerdict decides whether pqvolt can use key k of tok on m's hardware
// (keyprovider capability table + the module's mechanisms): the scheme, or
// the reason it cannot ("" scheme).
func keyVerdict(m moduleView, tok pkcs11.TokenListing, k pkcs11.KeyInfo) (scheme, reason string) {
	hw := keyprovider.HardwareForModule(m.Path, tok.Label)
	if m.Kind == moduleTPM {
		hw = keyprovider.HardwareTPM
	}
	scheme, err := keyprovider.CheckKey(hw, k.KeyType, k.Bits, keyprovider.MechsOf(tok))
	if err != nil {
		return "", err.Error()
	}
	return scheme, ""
}

// generateHintTypes describes `pkcs11 generate`'s default and --key-type
// choices for tok: "EC P-256 by default; --key-type rsa2048|...".
func generateHintTypes(m moduleView, tok pkcs11.TokenListing) string {
	hw := keyprovider.HardwareForModule(m.Path, tok.Label)
	if m.Kind == moduleTPM {
		hw = keyprovider.HardwareTPM
	}
	mechs := keyprovider.MechsOf(tok)
	var names []string
	for _, g := range keyprovider.GenerateChoices(hw, mechs) {
		names = append(names, g.Name)
	}
	return fmt.Sprintf("%s by default; --key-type %s",
		keyprovider.GenKeyTypeDesc(keyprovider.DefaultNewKeyType(hw, mechs)), strings.Join(names, "|"))
}

// usableTokenKeys returns the keys of tok that pqvolt can use on module.
func usableTokenKeys(module string, tok pkcs11.TokenListing) []pkcs11.KeyInfo {
	m := moduleView{Kind: moduleKindOf(module, ""), Path: module}
	var out []pkcs11.KeyInfo
	for _, k := range tok.Keys {
		if _, reason := keyVerdict(m, tok, k); reason == "" {
			out = append(out, k)
		}
	}
	return out
}

// renderNoKeyHint prints how to create a key, only for the module it applies to.
func renderNoKeyHint(w io.Writer, m moduleView, tok pkcs11.TokenListing) {
	switch m.Kind {
	case moduleTPM:
		fmt.Fprintf(w, "    Create one on the TPM with (%s):\n", generateHintTypes(m, tok))
		if m.Path == "builtin" {
			fmt.Fprintf(w, "      pqvolt pkcs11 generate --token %s\n", tok.Label)
		} else {
			fmt.Fprintf(w, "      pqvolt pkcs11 generate --pkcs11-module embedded --token %s\n", tok.Label)
		}
	case moduleOpenSC:
		if !pivToken(m, tok) {
			fmt.Fprintln(w, "    Create an RSA or EC P-256 key with the card's own management tool.")
			return
		}
		// Never a slot-specific command: OpenSC does not show a PIV key that
		// has no certificate, so a slot that looks empty here may hold a key.
		if slots, known := pivSlotsInUse(m, tok); !known {
			fmt.Fprintln(w, "    Could not read which PIV slots are in use.")
		} else if len(slots) > 0 {
			fmt.Fprintf(w, "    PIV slots seen in use: %s (a key without a certificate is not shown here).\n", strings.Join(slots, ", "))
		}
		// Retired slots (item 19 D): OpenSC lists 82-95 only when the PIV Key
		// History object says they are in use, and ykman never writes it.
		// pqvolt explains and never writes the object itself.
		fmt.Fprintln(w, "    A key in a retired slot (82-95) is only listed when the card has a PIV Key History object;")
		fmt.Fprintln(w, "    ykman does not write one. If your key is in a retired slot, add the object yourself")
		fmt.Fprintln(w, "    (it only changes what OpenSC lists, no key is touched; 0x14 = 20 retired slots, 82-95).")
		fmt.Fprintln(w, "    Import overwrites an existing object, so check for one first (an error means there is none):")
		fmt.Fprintln(w, "      ykman piv objects export KEY_HISTORY -")
		fmt.Fprintln(w, "    If it prints data, keep a copy (ykman piv objects export KEY_HISTORY key-history.old.bin). Then")
		fmt.Fprintln(w, "    write the object, on macOS/Linux:")
		fmt.Fprintln(w, `      printf '\xc1\x01\x14\xc2\x01\x00\xfe\x00' > key-history.bin`)
		fmt.Fprintln(w, "    or in Windows PowerShell (printf does not work in cmd or PowerShell):")
		fmt.Fprintln(w, `      [IO.File]::WriteAllBytes("$PWD\key-history.bin", [byte[]](0xc1,0x01,0x14,0xc2,0x01,0x00,0xfe,0x00))`)
		fmt.Fprintln(w, "    and import it:")
		fmt.Fprintln(w, "      ykman piv objects import KEY_HISTORY key-history.bin")
		fmt.Fprintln(w, "    For a new key on a YubiKey: run `ykman piv info`, pick a slot that is empty, and use it with")
		fmt.Fprintln(w, "    `ykman piv keys generate --algorithm ECCP256 <slot> pub.pem` (this replaces whatever is in the slot),")
		fmt.Fprintln(w, "    then `ykman piv certificates generate --subject \"CN=pqvolt\" <slot> pub.pem`.")
	default:
		fmt.Fprintf(w, "    Create one on the token with (%s):\n", generateHintTypes(m, tok))
		fmt.Fprintf(w, "      pqvolt pkcs11 generate --pkcs11-module %s --token %s\n", m.Path, tok.Label)
	}
}

// pivToken reports whether tok is OpenSC's PIV emulation (YubiKey, PIV
// cards). OpenSC labels the token "PIV_II" but replaces the label with the
// first certificate's CN (a YubiKey showed "nvolt"), so its manufacturer
// ("piv_II") and model count too.
func pivToken(m moduleView, tok pkcs11.TokenListing) bool {
	if m.Kind != moduleOpenSC {
		return false
	}
	for _, f := range []string{tok.Label, tok.Manufacturer, tok.Model} {
		if strings.Contains(strings.ToUpper(f), "PIV") {
			return true
		}
	}
	return false
}

// pivSlot returns the PIV slot of the key with CKA_ID id on an OpenSC PIV
// token (pkcs11.PIVSlots: slot 95 = id 24), or "".
func pivSlot(m moduleView, tok pkcs11.TokenListing, id []byte) string {
	if !pivToken(m, tok) {
		return ""
	}
	return pkcs11.PIVSlotForID(id)
}

// pivSlotsInUse returns the PIV key slots (9a/9c/9d/9e, then 82-95) that
// hold any visible key or certificate object, of any key type, and whether
// the object listing succeeded (false: occupancy unknown). It only reports
// what OpenSC shows; an empty result does not prove a slot is empty.
func pivSlotsInUse(m moduleView, tok pkcs11.TokenListing) ([]string, bool) {
	if !pivToken(m, tok) {
		return nil, false
	}
	used := map[string]bool{}
	for _, k := range tok.Keys {
		if slot := pivSlot(m, tok, k.ID); slot != "" {
			used[slot] = true
		}
	}
	for _, id := range tok.ObjectIDs {
		if slot := pivSlot(m, tok, id); slot != "" {
			used[slot] = true
		}
	}
	var out []string
	for _, p := range pkcs11.PIVSlots {
		if used[p.Slot] {
			out = append(out, p.Slot)
		}
	}
	return out, tok.ObjectsListed
}

func sameModule(a, b string) bool {
	if a == b {
		return true
	}
	if a == "" || b == "" || a == "embedded" || b == "embedded" {
		return false
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

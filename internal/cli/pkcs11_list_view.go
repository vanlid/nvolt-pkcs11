package cli

import (
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"strings"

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
func moduleKindOf(path, source string) moduleKind {
	if path == "embedded" || source == "embedded" {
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
	if m.Kind == moduleTPM {
		fmt.Fprintln(w, "  Path:  embedded (compiled into pqvolt; --pkcs11-module embedded)")
	} else {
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
	for _, tok := range m.Tokens {
		renderToken(w, m, tok, v)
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

	if len(tok.Keys) == 0 {
		if slots, known := pivSlotsInUse(m, tok); known && len(slots) > 0 {
			fmt.Fprintf(w, "    no RSA key pqvolt can use yet (PIV slot %s holds another key or certificate)\n", strings.Join(slots, ", "))
		} else {
			fmt.Fprintln(w, "    no key yet")
		}
		renderNoKeyHint(w, m, tok)
		return
	}
	for _, k := range tok.Keys {
		size := "RSA (size hidden until login)"
		if k.Bits > 0 {
			size = fmt.Sprintf("RSA-%d", k.Bits)
		}
		line := fmt.Sprintf("    %s  id %s", size, hex.EncodeToString(k.ID))
		if slot := pivSlot(m, tok, k.ID); slot != "" {
			line += " (PIV slot " + slot + ")"
		}
		if usesToken && string(cur.ID) == string(k.ID) {
			line += "   <- this machine's key"
		}
		fmt.Fprintln(w, line)
		if v.Verbose {
			if k.Label != "" {
				fmt.Fprintf(w, "      Label: %s\n", k.Label)
			}
			if k.Fingerprint != "" {
				fmt.Fprintf(w, "      Fingerprint: %s\n", k.Fingerprint)
			}
		}
	}
}

// renderNoKeyHint prints how to create a key, only for the module it applies to.
func renderNoKeyHint(w io.Writer, m moduleView, tok pkcs11.TokenListing) {
	switch m.Kind {
	case moduleTPM:
		fmt.Fprintln(w, "    Create one on the TPM with:")
		fmt.Fprintf(w, "      pqvolt pkcs11 generate --pkcs11-module embedded --token %s\n", tok.Label)
	case moduleOpenSC:
		if !pivToken(m, tok) {
			fmt.Fprintln(w, "    Create an RSA key with the card's own management tool.")
			return
		}
		// Never a slot-specific command: OpenSC does not show a PIV key that
		// has no certificate, so a slot that looks empty here may hold a key.
		if slots, known := pivSlotsInUse(m, tok); !known {
			fmt.Fprintln(w, "    Could not read which PIV slots are in use.")
		} else if len(slots) > 0 {
			fmt.Fprintf(w, "    PIV slots seen in use: %s (a key without a certificate is not shown here).\n", strings.Join(slots, ", "))
		}
		fmt.Fprintln(w, "    On a YubiKey: run `ykman piv info`, pick a slot that is empty, and use it with")
		fmt.Fprintln(w, "    `ykman piv keys generate --algorithm RSA2048 <slot> pub.pem` (this replaces whatever is in the slot),")
		fmt.Fprintln(w, "    then `ykman piv certificates generate --subject \"CN=pqvolt\" <slot> pub.pem`.")
	default:
		fmt.Fprintln(w, "    Create one on the token with:")
		fmt.Fprintf(w, "      pqvolt pkcs11 generate --pkcs11-module %s --token %s\n", m.Path, tok.Label)
	}
}

// OpenSC exposes the PIV key slots under fixed object IDs.
var pivSlotByID = []struct {
	id   byte
	slot string
}{{0x01, "9a"}, {0x02, "9c"}, {0x03, "9d"}, {0x04, "9e"}}

func pivToken(m moduleView, tok pkcs11.TokenListing) bool {
	return m.Kind == moduleOpenSC && strings.Contains(strings.ToUpper(tok.Label), "PIV")
}

func pivSlot(m moduleView, tok pkcs11.TokenListing, id []byte) string {
	if !pivToken(m, tok) || len(id) != 1 {
		return ""
	}
	for _, p := range pivSlotByID {
		if p.id == id[0] {
			return p.slot
		}
	}
	return ""
}

// pivSlotsInUse returns the PIV key slots (9a/9c/9d/9e, in that order) that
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
	for _, p := range pivSlotByID {
		if used[p.slot] {
			out = append(out, p.slot)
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

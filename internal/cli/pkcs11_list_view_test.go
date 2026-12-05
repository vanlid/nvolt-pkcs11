package cli

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/pkcs11"
)

var updateGolden = flag.Bool("update", false, "rewrite testdata/pkcs11-list/*.golden")

const tpmCaps = "Mfg AMD (0), Vendor AMD, Fw 6.32 (0x20006), FIPS 140-2 0, CC-EAL4 0"

func tpmModule(tokens ...pkcs11.TokenListing) moduleView {
	return moduleView{Kind: moduleTPM, Path: "embedded", Source: "embedded", TPMInfo: tpmCaps, Tokens: tokens}
}

func openSCModule(tokens ...pkcs11.TokenListing) moduleView {
	return moduleView{Kind: moduleOpenSC, Name: "OpenSC", Path: "/opt/homebrew/lib/opensc-pkcs11.so", Source: "path", Tokens: tokens}
}

func rsaKey(tok string, id byte) pkcs11.KeyInfo {
	return pkcs11.KeyInfo{TokenLabel: tok, Label: "key-" + tok, ID: []byte{id}, Bits: 2048,
		Fingerprint: "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"}
}

var pkcs11ListCases = []struct {
	name string
	view pkcs11ListView
}{
	{"tpm-no-key", pkcs11ListView{
		Env:     []envVar{{"NVOLT_CONFIG", `C:\Users\w\.nvolt-c-test`}},
		Modules: []moduleView{tpmModule(pkcs11.TokenListing{Label: "wolfPKCS11"})},
	}},
	// tpm_static binary (module linked in, discovered as "builtin").
	{"tpm-static-builtin-no-key", pkcs11ListView{
		Modules: []moduleView{{Kind: moduleKindOf("builtin", "builtin"), Name: "Built-in TPM module", Path: "builtin",
			Source: "builtin", TPMInfo: tpmCaps, Tokens: []pkcs11.TokenListing{{Label: "wolfPKCS11"}}}},
	}},
	{"tpm-with-key-current", pkcs11ListView{
		Current: &currentPKCS11Key{Module: "embedded", Token: "wolfPKCS11", ID: []byte{1}},
		Modules: []moduleView{tpmModule(pkcs11.TokenListing{Label: "wolfPKCS11", Keys: []pkcs11.KeyInfo{rsaKey("wolfPKCS11", 1)}})},
	}},
	{"yubikey-key-in-9d", pkcs11ListView{
		Current: &currentPKCS11Key{Module: "/opt/homebrew/lib/opensc-pkcs11.so", Token: "PIV_II", ID: []byte{3}},
		Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "PIV_II", Keys: []pkcs11.KeyInfo{rsaKey("PIV_II", 3)}})},
	}},
	{"yubikey-no-key", pkcs11ListView{
		Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "PIV_II", ObjectsListed: true})},
	}},
	// An EC key (with certificate) in 9d: RSA-only discovery leaves Keys
	// empty, but the slot is occupied and must not be suggested.
	{"yubikey-ec-key-in-9d", pkcs11ListView{
		Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "PIV_II", ObjectIDs: [][]byte{{3}}, ObjectsListed: true})},
	}},
	{"yubikey-occupancy-unknown", pkcs11ListView{
		Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "PIV_II", ObjectsListed: false})},
	}},
	{"opensc-non-piv-card", pkcs11ListView{
		Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "OpenPGP card (User PIN)", ObjectsListed: true, HWSlot: boolPtr(true)})},
	}},
	{"opensc-and-tpm-verbose", pkcs11ListView{
		Env:     []envVar{{"NVOLT_CONFIG", "/home/w/.nvolt-test"}, {"PQVOLT_CONFIG", "/home/w/.nvolt-test"}},
		Current: &currentPKCS11Key{Module: "/opt/homebrew/lib/opensc-pkcs11.so", Token: "PIV_II", ID: []byte{3}},
		Verbose: true,
		Modules: []moduleView{
			openSCModule(pkcs11.TokenListing{Label: "PIV_II", Keys: []pkcs11.KeyInfo{rsaKey("PIV_II", 1), rsaKey("PIV_II", 3)}}),
			{Kind: moduleOther, Name: "p11-kit", Path: "/usr/lib/p11-kit-proxy.so", Source: "p11-kit", Err: "C_Initialize: CKR_GENERAL_ERROR"},
			{Kind: moduleOther, Name: "SoftHSM", Path: "/usr/lib/softhsm/libsofthsm2.so", Source: "path",
				Tokens: []pkcs11.TokenListing{{Label: "dev"}, {Label: "hidden", Keys: []pkcs11.KeyInfo{{ID: []byte{0x0a, 0x0b}}}}}},
			tpmModule(pkcs11.TokenListing{Label: "wolfPKCS11"}),
		},
	}},
	{"no-modules", pkcs11ListView{}},
	// rc2 items 19-20: key types and "usable by pqvolt".
	{"tpm-p256-current", pkcs11ListView{
		Current: &currentPKCS11Key{Module: "embedded", Token: "wolfPKCS11", ID: []byte{1}},
		Modules: []moduleView{tpmModule(pkcs11.TokenListing{Label: "wolfPKCS11", Keys: []pkcs11.KeyInfo{ecKey("wolfPKCS11", 1, "p256", 256)}})},
	}},
	{"tpm-ec-hidden-prelogin", pkcs11ListView{
		Modules: []moduleView{tpmModule(pkcs11.TokenListing{Label: "wolfPKCS11", Keys: []pkcs11.KeyInfo{{TokenLabel: "wolfPKCS11", ID: []byte{1}, KeyType: pkcs11.KeyTypeECHidden}}})},
	}},
	{"tpm-p521-refused", pkcs11ListView{
		Modules: []moduleView{tpmModule(pkcs11.TokenListing{Label: "wolfPKCS11", Keys: []pkcs11.KeyInfo{ecKey("wolfPKCS11", 2, "p521", 521)}})},
	}},
	{"yubikey-p256-retired-95", pkcs11ListView{
		Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "PIV_II", ObjectsListed: true,
			Keys: []pkcs11.KeyInfo{rsaKey("PIV_II", 3), ecKey("PIV_II", 0x24, "p256", 256)}})},
	}},
	{"yubikey-only-ed25519", pkcs11ListView{
		Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "PIV_II", ObjectsListed: true, ObjectIDs: [][]byte{{2}},
			Keys: []pkcs11.KeyInfo{{TokenLabel: "PIV_II", ID: []byte{2}, KeyType: "ed25519", Bits: 256}}})},
	}},
	{"softhsm-no-usable-key", pkcs11ListView{
		Modules: []moduleView{{Kind: moduleOther, Name: "SoftHSM", Path: "/usr/lib/softhsm/libsofthsm2.so", Source: "path",
			Tokens: []pkcs11.TokenListing{{Label: "dev", Keys: []pkcs11.KeyInfo{
				{TokenLabel: "dev", ID: []byte{1}, KeyType: "secp256k1", Bits: 256},
				{TokenLabel: "dev", ID: []byte{2}, KeyType: "rsa", Bits: 1024},
			}}}}},
	}},
}

func boolPtr(v bool) *bool { return &v }

// rc2 item 24 D: protection level per token, key origin per key.
func init() {
	imported := rsaKey("wolfPKCS11", 1)
	imported.Attrs = pkcs11.KeyAttrs{Local: boolPtr(false)}
	local := ecKey("dev", 2, "p256", 256)
	local.Attrs = pkcs11.KeyAttrs{Local: boolPtr(true), Sensitive: boolPtr(true), NeverExtractable: boolPtr(true), Extractable: boolPtr(false)}
	weak := rsaKey("dev", 3)
	weak.Attrs = pkcs11.KeyAttrs{Local: boolPtr(false), Sensitive: boolPtr(false)}
	pkcs11ListCases = append(pkcs11ListCases,
		struct {
			name string
			view pkcs11ListView
		}{"protection-levels", pkcs11ListView{Modules: []moduleView{
			tpmModule(pkcs11.TokenListing{Label: "wolfPKCS11", Keys: []pkcs11.KeyInfo{imported}}),
			{Kind: moduleOther, Name: "SoftHSM", Path: "/usr/lib/softhsm/libsofthsm2.so", Source: "path",
				Tokens: []pkcs11.TokenListing{{Label: "dev", HWSlot: boolPtr(false), Keys: []pkcs11.KeyInfo{local, weak}}}},
			{Kind: moduleOther, Name: "libtpm2_pkcs11.so", Path: "/usr/lib/x86_64-linux-gnu/pkcs11/libtpm2_pkcs11.so", Source: "path",
				Tokens: []pkcs11.TokenListing{{Label: "nvolt", HWSlot: boolPtr(false)}}},
			{Kind: moduleOther, Name: "yubihsm_pkcs11.so", Path: "/usr/lib/yubihsm_pkcs11.so", Source: "path",
				Tokens: []pkcs11.TokenListing{{Label: "YubiHSM", HWSlot: boolPtr(true)}}},
		}}},
		struct {
			name string
			view pkcs11ListView
		}{"duplicate-labels", pkcs11ListView{Modules: []moduleView{
			openSCModule(pkcs11.TokenListing{Label: "PIV_II", ObjectsListed: true, Keys: []pkcs11.KeyInfo{rsaKey("PIV_II", 3)}},
				pkcs11.TokenListing{Label: "PIV_II", ObjectsListed: true, Keys: []pkcs11.KeyInfo{rsaKey("PIV_II", 3)}}),
		}}})
}

func ecKey(tok string, id byte, kt string, bits int) pkcs11.KeyInfo {
	return pkcs11.KeyInfo{TokenLabel: tok, Label: "ec-" + tok, ID: []byte{id}, KeyType: kt, Bits: bits,
		Fingerprint: "SHA256:ECabcdefghijklmnopqrstuvwxyz0123456789ABCDE"}
}

func TestRenderPKCS11ListGolden(t *testing.T) {
	for _, c := range pkcs11ListCases {
		t.Run(c.name, func(t *testing.T) {
			var buf bytes.Buffer
			renderPKCS11List(&buf, c.view)
			path := filepath.Join("testdata", "pkcs11-list", c.name+".golden")
			if *updateGolden {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run go test ./internal/cli -run Golden -update)", err)
			}
			if buf.String() != string(want) {
				t.Errorf("output differs from %s:\n--- got ---\n%s--- want ---\n%s", path, buf.String(), want)
			}
		})
	}
}

// The ykman (YubiKey) hint must never appear for the TPM, and never for a
// token whose slot 9d already holds a key.
func TestRenderPKCS11ListHintsOnlyWhereTheyApply(t *testing.T) {
	render := func(v pkcs11ListView) string {
		var b bytes.Buffer
		renderPKCS11List(&b, v)
		return b.String()
	}
	tpm := render(pkcs11ListView{Modules: []moduleView{tpmModule(pkcs11.TokenListing{Label: "wolfPKCS11"})}})
	if strings.Contains(tpm, "ykman") {
		t.Errorf("TPM token without a key got the YubiKey hint:\n%s", tpm)
	}
	if !strings.Contains(tpm, "pqvolt pkcs11 generate --pkcs11-module embedded --token wolfPKCS11") {
		t.Errorf("TPM token without a key lacks the TPM hint:\n%s", tpm)
	}
	yk := render(pkcs11ListView{Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "PIV_II", Keys: []pkcs11.KeyInfo{rsaKey("PIV_II", 3)}})}})
	if strings.Contains(yk, "ykman") || strings.Contains(yk, "generate") {
		t.Errorf("YubiKey with a key in 9d got a create-key hint:\n%s", yk)
	}
	empty := render(pkcs11ListView{Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "PIV_II", ObjectsListed: true})}})
	if strings.Contains(empty, "--pkcs11-module embedded") {
		t.Errorf("YubiKey token got the TPM hint:\n%s", empty)
	}
	if !strings.Contains(empty, "ykman piv info") || strings.Index(empty, "ykman piv info") > strings.Index(empty, "ykman piv keys generate") {
		t.Errorf("ykman command not preceded by the check-first instruction:\n%s", empty)
	}
	card := render(pkcs11ListView{Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "OpenPGP card (User PIN)", ObjectsListed: true, HWSlot: boolPtr(true)})}})
	if strings.Contains(card, "ykman") || strings.Contains(card, "--pkcs11-module embedded") {
		t.Errorf("non-PIV smart card got a YubiKey/TPM hint:\n%s", card)
	}
}

// No slot-specific ykman command is ever printed: OpenSC cannot see a PIV key
// that has no certificate, so an empty-looking slot may be occupied.
func TestNoSlotSpecificYkmanCommand(t *testing.T) {
	for _, tok := range []pkcs11.TokenListing{
		{Label: "PIV_II", ObjectsListed: true},
		{Label: "PIV_II", ObjectIDs: [][]byte{{3}}, ObjectsListed: true},
		{Label: "PIV_II", ObjectIDs: [][]byte{{1}, {2}}, ObjectsListed: true},
		{Label: "PIV_II"},
	} {
		var b bytes.Buffer
		renderPKCS11List(&b, pkcs11ListView{Modules: []moduleView{openSCModule(tok)}})
		out := b.String()
		for _, slot := range []string{"9a", "9c", "9d", "9e"} {
			if strings.Contains(out, "generate --algorithm RSA2048 "+slot) || strings.Contains(out, "\" "+slot+" pub.pem") {
				t.Errorf("%+v: slot-specific command for %s:\n%s", tok, slot, out)
			}
		}
		if !strings.Contains(out, "ykman piv info") || !strings.Contains(out, "this replaces whatever is in the slot") {
			t.Errorf("%+v: missing generic ykman instruction:\n%s", tok, out)
		}
	}
}

func TestPIVSlotsInUse(t *testing.T) {
	m := openSCModule()
	tok := pkcs11.TokenListing{Label: "PIV_II", ObjectIDs: [][]byte{{3}, {1}, {0x0a, 0x0b}}, ObjectsListed: true,
		Keys: []pkcs11.KeyInfo{{ID: []byte{3}}}}
	got, known := pivSlotsInUse(m, tok)
	if !known || strings.Join(got, ",") != "9a,9d" {
		t.Errorf("pivSlotsInUse = %v, %v; want [9a 9d], true", got, known)
	}
	tok.ObjectsListed = false
	if _, known := pivSlotsInUse(m, tok); known {
		t.Error("occupancy reported known although the object listing failed")
	}
}

func TestModuleKindOf(t *testing.T) {
	for _, c := range []struct {
		path, source string
		want         moduleKind
	}{
		{"embedded", "embedded", moduleTPM},
		// tpm_static builds (pqvolt-linux-*-tpm-static): the module is linked in
		// and discovered as "builtin".
		{"builtin", "builtin", moduleTPM},
		{"builtin", "", moduleTPM},
		{"/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so", "path", moduleOpenSC},
		{`C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll`, "registry", moduleOpenSC},
		{"/usr/lib/softhsm/libsofthsm2.so", "path", moduleOther},
	} {
		if got := moduleKindOf(c.path, c.source); got != c.want {
			t.Errorf("moduleKindOf(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

// Item 19 D: a PIV token with no usable key explains retired slots and the
// Key History object, never with a generate over a used slot.
func TestRetiredSlotHint(t *testing.T) {
	for _, tok := range []pkcs11.TokenListing{
		{Label: "PIV_II", ObjectsListed: true},
		{Label: "PIV_II", ObjectsListed: true, Keys: []pkcs11.KeyInfo{{ID: []byte{2}, KeyType: "ed25519"}}},
	} {
		var b bytes.Buffer
		renderPKCS11List(&b, pkcs11ListView{Modules: []moduleView{openSCModule(tok)}})
		out := b.String()
		if !strings.Contains(out, "ykman piv objects import KEY_HISTORY") || !strings.Contains(out, "82-95") {
			t.Errorf("missing retired-slot hint:\n%s", out)
		}
		if strings.Contains(out, "pqvolt pkcs11 generate") {
			t.Errorf("PIV token got a pqvolt generate hint:\n%s", out)
		}
	}
	// A usable key: no hint at all.
	var b bytes.Buffer
	renderPKCS11List(&b, pkcs11ListView{Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "PIV_II",
		Keys: []pkcs11.KeyInfo{ecKey("PIV_II", 0x24, "p256", 256)}})}})
	if strings.Contains(b.String(), "KEY_HISTORY") || !strings.Contains(b.String(), "(PIV slot 95)") {
		t.Errorf("usable retired-slot key:\n%s", b.String())
	}
}

// rc2 blocker: OpenSC replaces the PIV token label with a certificate's CN
// (the PC's YubiKey showed "Token: nvolt"); the manufacturer "piv_II" still
// marks it PIV, so slot 95's key (id 24) gets its slot label.
func TestPIVSlotLabelWithRenamedToken(t *testing.T) {
	var b bytes.Buffer
	renderPKCS11List(&b, pkcs11ListView{Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "nvolt", Manufacturer: "piv_II",
		Model: "PKCS#15 emulated", Keys: []pkcs11.KeyInfo{ecKey("nvolt", 0x24, "p256", 256)}})}})
	if !strings.Contains(b.String(), "EC P-256  id 24 (PIV slot 95)") {
		t.Errorf("no slot label:\n%s", b.String())
	}
}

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
	{"tpm-with-key-current", pkcs11ListView{
		Current: &currentPKCS11Key{Module: "embedded", Token: "wolfPKCS11", ID: []byte{1}},
		Modules: []moduleView{tpmModule(pkcs11.TokenListing{Label: "wolfPKCS11", Keys: []pkcs11.KeyInfo{rsaKey("wolfPKCS11", 1)}})},
	}},
	{"yubikey-key-in-9d", pkcs11ListView{
		Current: &currentPKCS11Key{Module: "/opt/homebrew/lib/opensc-pkcs11.so", Token: "PIV_II", ID: []byte{3}},
		Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "PIV_II", Keys: []pkcs11.KeyInfo{rsaKey("PIV_II", 3)}})},
	}},
	{"yubikey-no-key", pkcs11ListView{
		Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "PIV_II"})},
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
	empty := render(pkcs11ListView{Modules: []moduleView{openSCModule(pkcs11.TokenListing{Label: "PIV_II"})}})
	if strings.Contains(empty, "--pkcs11-module embedded") {
		t.Errorf("YubiKey token got the TPM hint:\n%s", empty)
	}
	if !strings.Contains(empty, "WARNING") || strings.Index(empty, "WARNING") > strings.Index(empty, "ykman piv keys generate") {
		t.Errorf("ykman command not preceded by the replace warning:\n%s", empty)
	}
}

func TestFreePIVSlotNeverOccupied(t *testing.T) {
	k := func(ids ...byte) []pkcs11.KeyInfo {
		var out []pkcs11.KeyInfo
		for _, id := range ids {
			out = append(out, pkcs11.KeyInfo{ID: []byte{id}})
		}
		return out
	}
	for _, c := range []struct {
		keys []pkcs11.KeyInfo
		want string
	}{
		{nil, "9d"},
		{k(3), "9a"},
		{k(3, 1), "9c"},
		{k(3, 1, 2), "9e"},
		{k(1, 2, 3, 4), ""},
	} {
		if got := freePIVSlot(c.keys); got != c.want {
			t.Errorf("freePIVSlot(%v) = %q, want %q", c.keys, got, c.want)
		}
	}
}

func TestModuleKindOf(t *testing.T) {
	for _, c := range []struct {
		path, source string
		want         moduleKind
	}{
		{"embedded", "embedded", moduleTPM},
		{"/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so", "path", moduleOpenSC},
		{`C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll`, "registry", moduleOpenSC},
		{"/usr/lib/softhsm/libsofthsm2.so", "path", moduleOther},
	} {
		if got := moduleKindOf(c.path, c.source); got != c.want {
			t.Errorf("moduleKindOf(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

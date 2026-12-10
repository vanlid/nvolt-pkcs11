package keyprovider

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"testing"

	"github.com/iluxav/nvolt/pkg/types"
)

// TestProtectionTagsEveryLevel pins the tag of every protection level.
func TestProtectionTagsEveryLevel(t *testing.T) {
	want := map[ProtectionLevel][]string{
		ProtectionSoftware:    {"sw"},
		ProtectionTPMSoftPIN:  {"tpm", "sw-pin"},
		ProtectionTPMPIN:      {"tpm"},
		ProtectionHardwarePIN: {"hw"},
	}
	for _, l := range AllProtectionLevels {
		got := ProtectionTags(l)
		if len(got) == 0 {
			t.Errorf("level %q has no tag: add it to protectionTags", l)
			continue
		}
		if w, ok := want[l]; !ok {
			t.Errorf("level %q: tag %v not pinned in this test", l, got)
		} else if !reflect.DeepEqual(got, w) {
			t.Errorf("ProtectionTags(%q) = %v, want %v", l, got, w)
		}
	}
	if len(want) != len(AllProtectionLevels) {
		t.Errorf("AllProtectionLevels has %d levels, test pins %d", len(AllProtectionLevels), len(want))
	}
	if got := ProtectionTags("no such level"); got != nil {
		t.Errorf("unknown level: %v, want nil", got)
	}
}

// TestAllProtectionLevelsComplete fails when a ProtectionLevel constant is
// added to protection.go without being listed in AllProtectionLevels (and so,
// through TestProtectionTagsEveryLevel, without a tag).
func TestAllProtectionLevelsComplete(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "protection.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[ProtectionLevel]bool{}
	for _, l := range AllProtectionLevels {
		listed[l] = true
	}
	n := 0
	for _, d := range f.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, s := range g.Specs {
			vs := s.(*ast.ValueSpec)
			if id, ok := vs.Type.(*ast.Ident); !ok || id.Name != "ProtectionLevel" {
				continue
			}
			for _, name := range vs.Names {
				n++
				obj := name.Name
				lit, ok := vs.Values[0].(*ast.BasicLit)
				if !ok {
					t.Fatalf("%s: value is not a literal", obj)
				}
				val := ProtectionLevel(lit.Value[1 : len(lit.Value)-1])
				if !listed[val] {
					t.Errorf("%s (%q) is not in AllProtectionLevels", obj, val)
				}
			}
		}
	}
	if n == 0 {
		t.Fatal("found no ProtectionLevel constants in protection.go")
	}
	if n != len(AllProtectionLevels) {
		t.Errorf("protection.go declares %d levels, AllProtectionLevels lists %d", n, len(AllProtectionLevels))
	}
}

func TestPQTag(t *testing.T) {
	cases := []struct {
		name string
		mi   *types.MachineInfo
		want string
	}{
		{"nil", nil, ""},
		{"classical", &types.MachineInfo{}, ""},
		{"sealer in the key source only", &types.MachineInfo{KeySource: &types.KeySource{PQSealer: SealerTPM}}, "pq:tpm"},
		{"software key source, not upgraded", &types.MachineInfo{KeySource: &types.KeySource{Source: "software"}}, ""},
		{"software sealer", &types.MachineInfo{PQ: &types.PQInfo{Sealer: SealerSoftware}}, "pq:sw"},
		{"keychain", &types.MachineInfo{PQ: &types.PQInfo{Sealer: SealerKeychain}}, "pq:keychain"},
		{"tpm", &types.MachineInfo{PQ: &types.PQInfo{Sealer: SealerTPM}}, "pq:tpm"},
		{"fido2", &types.MachineInfo{PQ: &types.PQInfo{Sealer: SealerFIDO2}}, "pq:fido2"},
		{"sealer from the key source", &types.MachineInfo{PQ: &types.PQInfo{}, KeySource: &types.KeySource{PQSealer: SealerFIDO2}}, "pq:fido2"},
		{"unknown sealer", &types.MachineInfo{PQ: &types.PQInfo{Sealer: "something-new"}}, "pq"},
		{"no sealer", &types.MachineInfo{PQ: &types.PQInfo{}}, "pq"},
	}
	for _, c := range cases {
		if got := PQTag(c.mi); got != c.want {
			t.Errorf("%s: PQTag = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestRecordProtectionTags(t *testing.T) {
	p11 := func(module, uri string) *types.KeySource {
		return &types.KeySource{Source: "pkcs11", Module: module, URI: uri}
	}
	cases := []struct {
		name string
		ks   *types.KeySource
		want []string
	}{
		{"no key source (upstream record)", nil, []string{"sw"}},
		{"software", &types.KeySource{Source: "software"}, []string{"sw"}},
		{"ssh key file", &types.KeySource{Path: "/home/u/.ssh/id_ed25519"}, []string{"sw"}},
		{"secure enclave", &types.KeySource{Source: types.KeySourceSecureEnclave}, []string{"hw"}},
		{"built-in TPM", p11("embedded", "pkcs11:token=wolfPKCS11;id=%01"), []string{"tpm"}},
		{"wolfPKCS11 dll", p11(`C:\Windows\System32\wolfpkcs11.dll`, "pkcs11:token=wolfPKCS11;id=%01"), []string{"tpm"}},
		{"tpm2-pkcs11", p11("/usr/lib/libtpm2_pkcs11.so", "pkcs11:token=nvolt;id=%01"), []string{"tpm"}},
		{"yubikey ykcs11", p11("/usr/local/lib/libykcs11.dylib", "pkcs11:token=YubiKey%20PIV%20%2312345;id=%03"), []string{"hw"}},
		{"yubikey opensc", p11("/usr/lib/opensc-pkcs11.so", "pkcs11:token=YubiKey%20PIV%20%2312345;id=%03"), []string{"hw"}},
		{"softhsm", p11("/usr/lib/softhsm/libsofthsm2.so", "pkcs11:token=t;id=%01"), []string{"sw"}},
		{"other token", p11("/opt/hsm/libvendor.so", "pkcs11:token=hsm;id=%01"), []string{"p11"}},
		{"opensc non-PIV card", p11("/usr/lib/opensc-pkcs11.so", "pkcs11:token=OpenPGP%20card;id=%01"), []string{"p11"}},
		{"unreadable URI", p11("/opt/hsm/libvendor.so", "not a uri"), []string{"p11"}},
	}
	for _, c := range cases {
		if got := RecordProtectionTags(c.ks); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: RecordProtectionTags = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestMachineTags(t *testing.T) {
	sw := &types.MachineInfo{}
	hybridSW := &types.MachineInfo{PQ: &types.PQInfo{Sealer: SealerSoftware}}
	tpm := &types.MachineInfo{
		KeySource: &types.KeySource{Source: "pkcs11", Module: "embedded", URI: "pkcs11:token=wolfPKCS11;id=%01", PQSealer: SealerTPM},
		PQ:        &types.PQInfo{Sealer: SealerTPM},
	}
	cases := []struct {
		name  string
		mi    *types.MachineInfo
		level ProtectionLevel
		want  string
	}{
		{"software, classical", sw, "", "[sw]"},
		{"software, hybrid", hybridSW, "", "[sw, pq:sw]"},
		{"tpm from the record", tpm, "", "[tpm, pq:tpm]"},
		{"tpm read from the token, PIN in software", tpm, ProtectionTPMSoftPIN, "[tpm, sw-pin, pq:tpm]"},
		{"tpm read from the token, PIN in the TPM", tpm, ProtectionTPMPIN, "[tpm, pq:tpm]"},
		{"nil machine", nil, "", "[sw]"},
	}
	for _, c := range cases {
		if got := FormatTags(MachineTags(c.mi, c.level)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if got := FormatTags(nil); got != "" {
		t.Errorf("FormatTags(nil) = %q", got)
	}
}

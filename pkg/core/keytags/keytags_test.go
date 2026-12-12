package keytags

import (
	"reflect"
	"testing"

	"github.com/iluxav/nvolt/pkg/types"
)

func TestRecordTags(t *testing.T) {
	p11 := func(module, uri string) *types.KeySource {
		return &types.KeySource{Source: "pkcs11", Module: module, URI: uri}
	}
	cases := []struct {
		name string
		mi   *types.MachineInfo
		want []string
	}{
		{"nil", nil, []string{"sw"}},
		{"upstream record", &types.MachineInfo{}, []string{"sw"}},
		{"software hybrid", &types.MachineInfo{PQ: &types.PQInfo{Sealer: "software"}}, []string{"sw", "pq:sw"}},
		{"mac secure enclave", &types.MachineInfo{KeySource: &types.KeySource{Source: types.KeySourceSecureEnclave, PQSealer: "keychain"}},
			[]string{"hw", "pq:keychain"}},
		{"yubikey", &types.MachineInfo{KeySource: p11("/usr/local/lib/libykcs11.dylib", "pkcs11:token=YubiKey%20PIV%20%2312345;id=%03"),
			PQ: &types.PQInfo{Sealer: "fido2"}}, []string{"hw", "pq:fido2"}},
		{"tpm", &types.MachineInfo{KeySource: p11("embedded", "pkcs11:token=wolfPKCS11;id=%01"), PQ: &types.PQInfo{Sealer: "tpm"}},
			[]string{"tpm", "pq:tpm"}},
		// The apps write no key_source: the sealer tells the phone.
		{"iPhone (Secure Enclave key, Keychain sealer)", &types.MachineInfo{KeyType: "p256", PQ: &types.PQInfo{Sealer: "keychain"}},
			[]string{"hw", "pq:keychain"}},
		{"Android (StrongBox key and sealer)", &types.MachineInfo{KeyType: "p256", PQ: &types.PQInfo{Sealer: "strongbox"}},
			[]string{"hw", "pq:strongbox"}},
		{"software key source with keychain sealer stays sw", &types.MachineInfo{KeySource: &types.KeySource{Source: "software"},
			PQ: &types.PQInfo{Sealer: "keychain"}}, []string{"sw", "pq:keychain"}},
	}
	for _, c := range cases {
		if got := RecordTags(c.mi); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: RecordTags = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestParsePKCS11URI(t *testing.T) {
	tok, id, err := ParsePKCS11URI("pkcs11:token=YubiKey%20PIV;id=%03")
	if err != nil || tok != "YubiKey PIV" || !reflect.DeepEqual(id, []byte{3}) {
		t.Fatalf("got %q %v %v", tok, id, err)
	}
	for _, bad := range []string{"token=x;id=%01", "pkcs11:id=%01", "pkcs11:token=x", "pkcs11:token=%zz;id=%01"} {
		if _, _, err := ParsePKCS11URI(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

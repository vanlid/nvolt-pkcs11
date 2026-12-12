//go:build pkcs11

package cli

import (
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/types"
)

// rc2 item 24 H: init/upgrade/rebind print one informational line for
// pin_mode none; nothing is refused. Modules that cannot be opened here fall
// back to the classification by module kind.
func TestPinNoneNoticeKeySource(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		ks   types.KeySource
		want string
	}{
		{types.KeySource{Source: "pkcs11", Module: dir + "/wolfpkcs11.so", URI: "pkcs11:token=wolfPKCS11;id=%01", PinMode: "none"},
			"the ML-KEM seal is not machine-bound without a PIN"},
		{types.KeySource{Source: "pkcs11", Module: dir + "/libtpm2_pkcs11.so", URI: "pkcs11:token=nvolt;id=%01", PinMode: "none"},
			"bound to this machine: protects against copying, not against someone using it"},
		{types.KeySource{Source: "pkcs11", Module: dir + "/opensc-pkcs11.so", URI: "pkcs11:token=PIV_II;id=%03", PinMode: "none"},
			"no PIN is asked"},
		{types.KeySource{Source: "pkcs11", Module: dir + "/libsofthsm2.so", URI: "pkcs11:token=dev;id=%01", PinMode: "none"},
			"software token"},
		{types.KeySource{Source: "pkcs11", Module: dir + "/wolfpkcs11.so", URI: "pkcs11:token=wolfPKCS11;id=%01", PinMode: "prompt"}, ""},
		{types.KeySource{Source: "pkcs11", Module: dir + "/wolfpkcs11.so", URI: "pkcs11:token=wolfPKCS11;id=%01", PinMode: "env"}, ""},
		{types.KeySource{Source: "software", PinMode: "none"}, ""},
	}
	for _, c := range cases {
		got := pinNoneNotice(&c.ks)
		if c.want == "" {
			if got != "" {
				t.Errorf("%s/%s: unexpected notice %q", c.ks.Module, c.ks.PinMode, got)
			}
			continue
		}
		if !strings.Contains(got, c.want) || !strings.HasPrefix(got, "pin_mode none: ") {
			t.Errorf("%s: %q, want containing %q", c.ks.Module, got, c.want)
		}
	}
}

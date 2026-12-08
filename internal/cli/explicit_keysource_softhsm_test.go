//go:build pkcs11

package cli

import (
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/internal/pkcs11"
)

// rc2 blocker (PC full test, findings 2+3) on a real token: the YubiKey's
// P-256 key in PIV slot 95 is OpenSC CKA_ID 0x24, listed as "id 24"; the plan
// enrolled id=%18. That id names no key, and the enrol path then fell through
// to the RSA search ("no RSA private key found for id 18"). Now it says the
// token has no key with id 18 and lists id 24 (EC P-256); nothing is created;
// the listed id enrols as p256.
func TestJoinPKCS11WrongIDOnECTokenFailsClosed(t *testing.T) {
	mod := hsmtest.Provision(t)
	m, err := pkcs11.Open(mod)
	if err != nil {
		t.Fatal(err)
	}
	sess, err := m.OpenSessionRW(hsmtest.TokenLabel)
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Login(hsmtest.PIN); err != nil {
		t.Fatal(err)
	}
	c, _ := pkcs11.CurveByKeyType("p256")
	if _, err := sess.GenerateECKeyPair("yk95", []byte{0x24}, c, false); err != nil {
		t.Fatal(err)
	}
	_ = sess.Close()
	_ = m.Close()

	wrong := "pkcs11:token=" + hsmtest.TokenLabel + ";id=%18;type=private"
	for _, args := range [][]string{
		{"join", "--pkcs11", "--pkcs11-module", mod, "--pkcs11-uri", wrong, "--pkcs11-pin-mode", "env"},
		{"machine", "init", "--pkcs11", "--pkcs11-module", mod, "--pkcs11-uri", wrong, "--pkcs11-pin-mode", "env"},
	} {
		t.Run(strings.Join(args[:2], " "), func(t *testing.T) {
			home, work := explicitKeySourceHome(t)
			err := runCLIArgs(t, args...)
			if err == nil {
				t.Fatal("enrolled a key id that is not on the token")
			}
			msg := err.Error()
			if strings.Contains(msg, "no RSA private key found") {
				t.Errorf("EC token answered with the RSA-only error: %v", err)
			}
			for _, want := range []string{"no key with id 18", "id 24 (EC P-256)", "pkcs11 list"} {
				if !strings.Contains(msg, want) {
					t.Errorf("error lacks %q: %v", want, err)
				}
			}
			assertNothingCreated(t, home, work)
		})
	}

	t.Run("listed id enrols", func(t *testing.T) {
		explicitKeySourceHome(t)
		right := "pkcs11:token=" + hsmtest.TokenLabel + ";id=%24;type=private"
		if err := runCLIArgs(t, "machine", "init", "--pkcs11", "--pkcs11-module", mod, "--pkcs11-uri", right, "--pkcs11-pin-mode", "env"); err != nil {
			t.Fatal(err)
		}
		if mi := readMachineInfo(t); mi.KeyType != "p256" || mi.KeySource == nil || mi.KeySource.Source != "pkcs11" {
			t.Fatalf("machine-info: key_type %q, key_source %+v", mi.KeyType, mi.KeySource)
		}
	})
}

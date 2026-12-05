package keyprovider

import (
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/types"
)

func TestChooseAutoSealer(t *testing.T) {
	tri := func(v Tri) func() Tri { return func() Tri { return v } }
	piv := &types.KeySource{Source: "pkcs11", Module: "/usr/lib/opensc-pkcs11.so", URI: "pkcs11:token=PIV_II;id=%03"}
	tpm := &types.KeySource{Source: "pkcs11", Module: "embedded", URI: "pkcs11:token=wolfPKCS11;id=%01"}
	hsm := &types.KeySource{Source: "pkcs11", Module: "/usr/lib/softhsm/libsofthsm2.so", URI: "pkcs11:token=dev;id=%01"}
	sshPIV := &types.KeySource{Source: "pkcs11", Module: "/usr/lib/opensc-pkcs11.so", Path: "/home/u/.ssh/id_ecdsa"}
	cases := []struct {
		name     string
		src      *types.KeySource
		caps     SealerCaps
		want     string
		noteHas  string
		errHas   string
		probeHit bool
	}{
		{"software machine", &types.KeySource{Source: "software"}, SealerCaps{}, SealerSoftware, "", "", false},
		{"secure enclave", &types.KeySource{Source: types.KeySourceSecureEnclave}, SealerCaps{}, SealerKeychain, "", "", false},
		{"TPM, not probed", tpm, SealerCaps{}, SealerTPM, "", "", false},
		{"TPM token without AES-GCM, Windows", tpm, SealerCaps{FIDO2: true, TokenAESGCM: tri(TriNo), Token: "wolfPKCS11"}, SealerFIDO2,
			`token "wolfPKCS11" cannot hold AES-GCM secret keys (PIV/OpenPGP cards cannot): sealing the ML-KEM seed with fido2`, "", true},
		{"YubiKey PIV on Windows", piv, SealerCaps{FIDO2: true, TokenAESGCM: tri(TriNo), Token: "PIV_II"}, SealerFIDO2, "", "", false},
		{"YubiKey PIV off Windows, no key file", piv, SealerCaps{TokenAESGCM: tri(TriNo), Token: "PIV_II"}, "", "",
			`token "PIV_II" cannot hold AES-GCM secret keys, the fido2 sealer is not available here (it needs Windows WebAuthn, or libfido2 on macOS/Linux), and the software sealer needs a key file`, true},
		{"YubiKey PIV off Windows, SSH key file", sshPIV, SealerCaps{Software: true, TokenAESGCM: tri(TriNo)}, SealerSoftware,
			"sealing the ML-KEM seed with the software sealer (your key file) instead", "", true},
		{"OpenSC token with AES-GCM off Windows", piv, SealerCaps{TokenAESGCM: tri(TriYes), Token: "HSM"}, SealerTPM,
			`the fido2 sealer is not available here (it needs Windows WebAuthn, or libfido2 on macOS/Linux); sealing the ML-KEM seed with AES-GCM on token "HSM" instead`, "", true},
		{"SoftHSM with AES-GCM", hsm, SealerCaps{TokenAESGCM: tri(TriYes)}, SealerTPM, "", "", true},
		{"SoftHSM, module silent", hsm, SealerCaps{TokenAESGCM: tri(TriUnknown)}, "", "", "cannot pick a pq sealer", true},
		{"token without AES-GCM, Windows", hsm, SealerCaps{FIDO2: true, TokenAESGCM: tri(TriNo), Token: "OpenPGP card (User PIN)"}, SealerFIDO2,
			`token "OpenPGP card (User PIN)" cannot hold AES-GCM secret keys`, "", true},
	}
	for _, c := range cases {
		hit := false
		if c.caps.TokenAESGCM != nil {
			inner := c.caps.TokenAESGCM
			c.caps.TokenAESGCM = func() Tri { hit = true; return inner() }
		}
		name, note, err := ChooseAutoSealer(c.src, c.caps)
		switch {
		case c.errHas != "":
			if err == nil || !strings.Contains(err.Error(), c.errHas) {
				t.Errorf("%s: err %v, want containing %q", c.name, err, c.errHas)
			}
		case err != nil:
			t.Errorf("%s: unexpected error %v", c.name, err)
		case name != c.want:
			t.Errorf("%s: sealer %q, want %q", c.name, name, c.want)
		case c.noteHas == "" && note != "":
			t.Errorf("%s: unexpected note %q", c.name, note)
		case !strings.Contains(note, c.noteHas):
			t.Errorf("%s: note %q, want containing %q", c.name, note, c.noteHas)
		}
		if hit != c.probeHit {
			t.Errorf("%s: token probed=%v, want %v", c.name, hit, c.probeHit)
		}
		if strings.Contains(note, "\n") {
			t.Errorf("%s: note must be one line: %q", c.name, note)
		}
	}
}

// TestChooseAutoSealerFIDO2MacLinux (rc2 item 29): a YubiKey PIV machine on
// macOS/Linux gets fido2 when libfido2 loads, and is told what to install
// when it does not.
func TestChooseAutoSealerFIDO2MacLinux(t *testing.T) {
	piv := &types.KeySource{Source: "pkcs11", Module: "/opt/homebrew/lib/opensc-pkcs11.so", URI: "pkcs11:token=PIV_II;id=%03"}
	ykcs11 := &types.KeySource{Source: "pkcs11", Module: "/usr/local/lib/libykcs11.dylib", URI: "pkcs11:token=YubiKey%20PIV;id=%03"}
	no := func() Tri { return TriNo }

	restore := SetFIDO2AvailableForTest(nil)
	for _, src := range []*types.KeySource{piv, ykcs11} {
		caps := DefaultSealerCaps(src)
		caps.TokenAESGCM = no
		if !caps.FIDO2 || caps.FIDO2Missing != "" {
			t.Fatalf("caps with libfido2: %+v", caps)
		}
		name, _, err := ChooseAutoSealer(src, caps)
		if err != nil || name != SealerFIDO2 {
			t.Fatalf("%s with libfido2: %q, %v; want fido2", src.Module, name, err)
		}
	}
	restore()

	restore = SetFIDO2AvailableForTest(libfido2Missing("searched /opt/homebrew/lib/libfido2.1.dylib"))
	defer restore()
	caps := DefaultSealerCaps(piv)
	caps.TokenAESGCM = no
	if caps.FIDO2 {
		t.Fatal("caps: FIDO2 true without libfido2")
	}
	_, _, err := ChooseAutoSealer(piv, caps)
	if err == nil {
		t.Fatal("no libfido2, no key file: want an error")
	}
	for _, want := range []string{"cannot hold AES-GCM", "libfido2", libfido2InstallHint(runtime.GOOS), "stays v1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "--sealer software") {
		t.Errorf("error on a PKCS#11 machine suggests --sealer software: %q", err)
	}
}

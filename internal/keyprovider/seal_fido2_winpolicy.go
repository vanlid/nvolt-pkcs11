package keyprovider

import "fmt"

// Windows FIDO2 path policy (rc1 C4; ledger "Post-rc2 A, Windows FIDO2 path
// policy", user decision 2026-12-05): the fido2 sealer on Windows uses
// webauthn.dll by default, also in an elevated process (elevation alone never
// changes behaviour). Direct libfido2 (the Mac/Linux binding, pqvolt asks the
// FIDO2 PIN itself) only with the explicit opt-in NVOLT_FIDO2_DIRECT=1 AND an
// elevated process: Windows blocks direct FIDO HID access for non-admin
// processes. Anything else is refused, naming both requirements. Both paths
// make and open the same credentials (item 29 cross-path check).
//
// The function is pure (the elevation check is passed in and only called
// when the opt-in is set) so it is unit-tested on every OS.

// fido2DirectEnv is the opt-in for direct libfido2 on Windows.
const fido2DirectEnv = "NVOLT_FIDO2_DIRECT"

type fido2WinPath int

const (
	fido2PathWebAuthn fido2WinPath = iota // webauthn.dll (Windows Security dialog)
	fido2PathLibfido2                     // direct libfido2 (opt-in + elevated)
)

func (p fido2WinPath) String() string {
	if p == fido2PathLibfido2 {
		return "libfido2"
	}
	return "webauthn.dll"
}

// windowsFIDO2Path picks the Windows FIDO2 path from the NVOLT_FIDO2_DIRECT
// value and the process's elevation. Only "1" opts in and only an unset or
// empty value means the default: any other value is refused rather than
// guessed (Mac's call, C4).
func windowsFIDO2Path(env string, elevated func() bool) (fido2WinPath, error) {
	switch env {
	case "":
		return fido2PathWebAuthn, nil
	case "1":
		if elevated() {
			return fido2PathLibfido2, nil
		}
		return 0, fmt.Errorf("%s=1 is set, but direct libfido2 access on Windows needs both %s=1 and an elevated "+
			"process (Run as Administrator), and this process is not elevated; unset %s to use Windows WebAuthn "+
			"(webauthn.dll), which works elevated or not", fido2DirectEnv, fido2DirectEnv, fido2DirectEnv)
	}
	return 0, fmt.Errorf("%s=%q: the only accepted value is 1 (direct libfido2, which also needs an elevated "+
		"process, Run as Administrator); unset it to use Windows WebAuthn (webauthn.dll)", fido2DirectEnv, env)
}

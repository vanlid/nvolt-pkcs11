package keyprovider

// The shared PIV/FIDO2 PIN setting (rc2 UX3-a), libfido2 path (macOS,
// Linux, and Windows with NVOLT_FIDO2_DIRECT=1 elevated, rc1 C4): on a PKCS#11 (YubiKey PIV) machine whose key_source.fido2_pin is
// same-as-pkcs11, the PIN the PKCS#11 token accepted in this command (typed,
// or NVOLT_PKCS11_PIN) is passed to the FIDO2 key once instead of asking.
//
//   - Only the preference is stored (machine-info.json key_source), never the
//     PIN: it lives in memory for this process (processPKCS11PIN) and is
//     wiped by ForgetFIDO2PIN when the command ends.
//   - One try only: on a wrong PIN the setting is turned off at once (atomic
//     write of machine-info.json, value "ask"), the user is told, and the
//     FIDO2 PIN is asked as usual; the PIV PIN is never tried again. The try
//     counts as one of the fido2PINAttempts, so it costs the YubiKey at most
//     one FIDO2 PIN try (3 wrong in a row need a re-plug, 8 lock FIDO2).
//   - The question "Is your FIDO2 PIN the same as the PIV PIN? [y/N]" is
//     asked once (then "ask" or same-as-pkcs11 is stored), at the first FIDO2
//     PIN prompt of a PKCS#11 machine after its PIV PIN was accepted, only on
//     a terminal; Enter means no. Unknown values are treated as "ask".
//   - Windows' default webauthn.dll path never uses it: its Security dialog
//     asks for the FIDO2 PIN and pqvolt never sees it (only libfido2Device
//     calls candidate).

import (
	"fmt"
	"sync"

	"github.com/iluxav/nvolt/internal/pinentry"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/types"
)

// sharedPINQuestion is the one-time question.
const sharedPINQuestion = "Is your FIDO2 PIN the same as the PIV PIN? [y/N] "

// sharedPINPolicy decides whether the fido2 sealer offers the PKCS#11 PIN to
// the FIDO2 key. Its funcs are seams for tests.
type sharedPINPolicy struct {
	mu    sync.Mutex
	used  bool // the PIV PIN was offered to the FIDO2 key in this process (at most once)
	asked bool // the question was asked in this process

	keySource   func() (types.KeySource, error) // this machine's key source
	pkcs11PIN   func() []byte                   // copy of the PIN the token accepted in this process, or nil
	interactive func() bool                     // may a question be asked (stdin is a terminal)?
	confirm     func(prompt string) (bool, error)
	save        func(value string) error // writes key_source.fido2_pin
}

// processSharedPIN is the policy of the real libfido2 device.
var processSharedPIN = sharedPINPolicy{
	keySource:   loadKeySource,
	pkcs11PIN:   processPKCS11PIN.get,
	interactive: pinentry.StdinIsTerminal,
	confirm:     pinentry.Confirm,
	save:        vault.SetLocalFIDO2PIN,
}

// reset forgets this process's state (ForgetFIDO2PIN).
func (s *sharedPINPolicy) reset() {
	s.mu.Lock()
	s.used, s.asked = false, false
	s.mu.Unlock()
}

// candidate returns the PKCS#11 PIN to try once as the FIDO2 PIN, or nil to
// ask for the FIDO2 PIN as usual. The caller clears the returned slice.
func (s *sharedPINPolicy) candidate(notify func(string)) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used {
		return nil
	}
	pin := s.pkcs11PIN()
	// No PIN accepted in this process (pin_mode none, a pinpad, or the
	// token not logged in yet): nothing to share. An empty PIN is never
	// sent to the FIDO2 key (it would mean "no user verification").
	if len(pin) == 0 {
		return nil
	}
	none := func() []byte { clear(pin); return nil }
	src, err := s.keySource()
	if err != nil || src.Source != sourcePKCS11 || src.PinMode == "none" || src.PinMode == "" {
		return none()
	}
	switch src.FIDO2PIN {
	case types.FIDO2PINSameAsPKCS11:
	case "":
		if s.asked || s.interactive == nil || !s.interactive() {
			return none()
		}
		s.asked = true
		yes, err := s.confirm(sharedPINQuestion)
		if err != nil {
			return none()
		}
		value := types.FIDO2PINAsk
		if yes {
			value = types.FIDO2PINSameAsPKCS11
		}
		if err := s.save(value); err != nil {
			notify(fmt.Sprintf("Could not save the FIDO2 PIN setting (%v); asking for the FIDO2 PIN.", err))
			return none()
		}
		if !yes {
			notify("Saved: the FIDO2 PIN is asked separately (`pqvolt machine set-fido2-pin same` changes it).")
			return none()
		}
		notify("Saved: the PIV PIN is tried once as the FIDO2 PIN (`pqvolt machine set-fido2-pin ask` turns it off).")
	default: // "ask" or a value this build does not know
		return none()
	}
	s.used = true
	return pin
}

// rejected turns the setting off after the FIDO2 key refused the PIV PIN.
func (s *sharedPINPolicy) rejected(notify func(string)) {
	if err := s.save(types.FIDO2PINAsk); err != nil {
		notify(fmt.Sprintf("Your FIDO2 PIN differs from the PIV PIN; turning the shared-PIN setting off failed (%v), "+
			"run `pqvolt machine set-fido2-pin ask`. Asking for the FIDO2 PIN.", err))
		return
	}
	notify("Your FIDO2 PIN differs from the PIV PIN; the shared-PIN setting was turned off, asking for the FIDO2 PIN.")
}

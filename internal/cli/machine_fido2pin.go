package cli

import (
	"errors"
	"fmt"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/types"
	"github.com/spf13/cobra"
)

// `pqvolt machine set-fido2-pin same|ask` (rc2 UX3-a): the shared PIV/FIDO2
// PIN setting, key_source.fido2_pin in this computer's machine-info.json.
// The fido2 sealer's side is keyprovider's seal_fido2_sharedpin.go.

// fido2PINByWindows is keyprovider.FIDO2PINAskedByWindows (a test seam):
// true on Windows' default webauthn.dll path, false on macOS/Linux and on
// Windows with NVOLT_FIDO2_DIRECT=1 in an elevated process (rc1 C4).
var fido2PINByWindows = keyprovider.FIDO2PINAskedByWindows

var machineSetFIDO2PINCmd = &cobra.Command{
	Use:   "set-fido2-pin same|ask",
	Short: "Use the PIV PIN as the YubiKey's FIDO2 PIN too (macOS/Linux)",
	Long: `Choose how the FIDO2 PIN is entered on a machine whose key is on a YubiKey
(PKCS#11/PIV) and whose post-quantum seed is sealed with the fido2 sealer.

  same  the PIV PIN this command just used (typed, or NVOLT_PKCS11_PIN) is
        passed to the FIDO2 key once instead of asking. If the key refuses
        it, the setting turns itself off ("ask"), says so, and asks for the
        FIDO2 PIN: it costs at most one FIDO2 PIN try, so a changed PIN can
        never lock the FIDO2 application.
  ask   ask for the FIDO2 PIN separately (the default).

Only the setting is stored (key_source.fido2_pin in this computer's
~/.nvolt/machines/machine-info.json, never shared through a vault); no PIN is
ever written to disk or the keychain, and nothing is kept between commands.
Without a PIV PIN (pin_mode none, a pinpad) the FIDO2 PIN is asked as usual.

The first FIDO2 PIN prompt on such a machine asks once, on a terminal, "Is
your FIDO2 PIN the same as the PIV PIN? [y/N]"; this command changes the
answer later. 'pqvolt status' shows the setting.

Windows: not available on the default path. Windows asks for the FIDO2 PIN
in its own Windows Security dialog and pqvolt never sees it, so the setting
is ignored there. It works with direct libfido2 (NVOLT_FIDO2_DIRECT=1 in an
elevated process), where pqvolt asks for the FIDO2 PIN itself.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		return runSetFIDO2PIN(args[0])
	},
}

func init() {
	machineCmd.AddCommand(machineSetFIDO2PINCmd)
}

func runSetFIDO2PIN(arg string) error {
	var value string
	switch arg {
	case "same", types.FIDO2PINSameAsPKCS11:
		value = types.FIDO2PINSameAsPKCS11
	case "ask":
		value = types.FIDO2PINAsk
	default:
		return fmt.Errorf("set-fido2-pin takes same or ask, not %q", arg)
	}
	if fido2PINByWindows() {
		return errors.New("not available on Windows with Windows WebAuthn: the Windows Security dialog asks for the FIDO2 PIN " +
			"and pqvolt never sees it (it works with direct libfido2: NVOLT_FIDO2_DIRECT=1 in an elevated process)")
	}
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		return fmt.Errorf("this computer has no machine identity yet (pqvolt machine init): %w", err)
	}
	src := mi.KeySource
	if value == types.FIDO2PINSameAsPKCS11 {
		if src == nil || src.Source != "pkcs11" {
			return errors.New("only for a machine whose key is on a PKCS#11 token (YubiKey PIV): there is no PIV PIN to share")
		}
		if src.PinMode == "none" || src.PinMode == "" {
			return errors.New("this machine's PKCS#11 key has pin_mode none, so there is no PIV PIN to share; the FIDO2 PIN stays asked")
		}
	}
	if src == nil {
		return errors.New("this machine has no key source to keep the setting in")
	}
	if err := vault.SetLocalFIDO2PIN(value); err != nil {
		return err
	}
	if value == types.FIDO2PINSameAsPKCS11 {
		ui.Success("The PIV PIN is now tried once as the FIDO2 PIN (a wrong one turns this off and asks)")
	} else {
		ui.Success("The FIDO2 PIN is now asked separately")
	}
	if src.PQSealer != keyprovider.SealerFIDO2 {
		ui.Info("%s", "This machine's pq seed is not sealed with fido2 (yet), so the setting has no effect until it is.")
	}
	return nil
}

// fido2PINStatus is 'pqvolt status's line for a PKCS#11 machine with the
// fido2 sealer ("" for any other machine).
func fido2PINStatus(src *types.KeySource) string {
	if src == nil || src.Source != "pkcs11" || src.PQSealer != keyprovider.SealerFIDO2 {
		return ""
	}
	if fido2PINByWindows() {
		return "asked by Windows (Windows Security dialog)"
	}
	if src.FIDO2PIN == types.FIDO2PINSameAsPKCS11 {
		if src.PinMode == "none" || src.PinMode == "" {
			return "same as the PIV PIN, but pin_mode none: asked separately"
		}
		return "same as the PIV PIN (one try, then asked; 'pqvolt machine set-fido2-pin ask' turns it off)"
	}
	return "asked separately ('pqvolt machine set-fido2-pin same' to use the PIV PIN)"
}

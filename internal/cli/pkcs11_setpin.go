//go:build pkcs11 || tpm_static

package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/pinentry"
	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/spf13/cobra"
)

var (
	setPINModule string
	setPINToken  string
)

// readCurrentPIN reads the current PIN without echo (a test seam).
var readCurrentPIN = func() (string, error) {
	b, err := pinentry.ReadPassphrase("Current token PIN: ")
	if err != nil {
		return "", err
	}
	defer clear(b)
	return string(b), nil
}

var pkcs11SetPINCmd = &cobra.Command{
	Use:   "set-pin",
	Short: "Change the PIN of a PKCS#11 token (C_SetPIN)",
	Long: `Change the user PIN of a PKCS#11 token: asks for the current PIN and the
new one (twice), hidden, then calls C_SetPIN. Works on any token that allows
it. Default token: this machine's key source (module and token from
machine-info.json); --pkcs11-module / --token pick another.

On the built-in TPM module the token key is re-sealed by the TPM under the
new PIN (rc2), and the SO PIN changes with it when it was the same PIN (pqvolt
initializes both with one PIN). A TPM token store still on the old PIN scheme
(p11/rc1) is migrated instead, with the usual backup.

For scripts: NVOLT_PKCS11_PIN (current) and NVOLT_PKCS11_NEW_PIN (new) are
used when stdin is not a terminal. With pin_mode env, set NVOLT_PKCS11_PIN to
the new PIN afterwards.`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error { return runPKCS11SetPIN() },
}

func init() {
	pkcs11Cmd.AddCommand(pkcs11SetPINCmd)
	pkcs11SetPINCmd.Flags().StringVar(&setPINModule, "pkcs11-module", "", "PKCS#11 module (default: this machine's)")
	pkcs11SetPINCmd.Flags().StringVar(&setPINToken, "token", "", "Token label (default: this machine's)")
}

func runPKCS11SetPIN() error {
	module, token, pinMode := setPINModule, setPINToken, ""
	if mi, err := vault.LoadMachineInfo(); err == nil && mi.KeySource != nil && mi.KeySource.Source == sourcePKCS11 {
		if module == "" {
			module = mi.KeySource.Module
		}
		if token == "" {
			if t, _, err := keyprovider.ParsePKCS11URI(mi.KeySource.URI); err == nil {
				token = t
			}
		}
		pinMode = mi.KeySource.PinMode
	}
	if token == "" {
		return errors.New("no token: pass --token (and --pkcs11-module), or run it on a machine whose key is on a PKCS#11 token")
	}
	path, err := resolveModuleForToken(module, token)
	if err != nil {
		return err
	}

	var oldPIN, newPIN string
	if !stdinIsTerminal() {
		oldPIN, newPIN = os.Getenv("NVOLT_PKCS11_PIN"), os.Getenv("NVOLT_PKCS11_NEW_PIN")
		if oldPIN == "" || newPIN == "" {
			return errors.New("set-pin: stdin is not a terminal; set NVOLT_PKCS11_PIN (current) and NVOLT_PKCS11_NEW_PIN (new)")
		}
		if len(newPIN) < pinentry.MinNewPIN || len(newPIN) > pinentry.MaxNewPIN {
			return fmt.Errorf("NVOLT_PKCS11_NEW_PIN must have %d to %d characters", pinentry.MinNewPIN, pinentry.MaxNewPIN)
		}
	} else {
		if oldPIN, err = readCurrentPIN(); err != nil {
			return err
		}
		if newPIN, err = readNewPIN("New token PIN: ", false); err != nil {
			return err
		}
	}

	m, err := pkcs11.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = m.Close() }()
	id, err := m.TokenIdentity(token)
	if err != nil {
		return err
	}
	if id.LegacyPINScheme() {
		// Migrate (backup first) straight to the new PIN.
		sess, err := m.OpenSession(token)
		if err != nil {
			return err
		}
		pkcs11.ChooseMigrationPIN = func(string) (string, string, error) { return newPIN, "", nil }
		err = sess.Login(oldPIN)
		_ = sess.Close()
		if err != nil {
			return err
		}
		if mig := pkcs11.TakeMigration(); mig != nil {
			if mi, err := vault.LoadMachineInfo(); err == nil && mi.PQ != nil && mi.KeySource != nil && mi.KeySource.PQSealer == keyprovider.SealerTPM {
				ui.Info("%s", "This hybrid machine's post-quantum key was not rotated: run `pqvolt machine upgrade --rotate-pq`.")
			}
		}
	} else {
		so, err := m.ChangePIN(token, oldPIN, newPIN)
		if err != nil {
			return fmt.Errorf("change the PIN of token %q: %w", token, err)
		}
		msg := fmt.Sprintf("Changed the PIN of token %q", token)
		if so {
			msg += " (and its SO PIN, which was the same)"
		}
		ui.Success("%s", msg)
	}
	if pinMode == "env" {
		ui.Info("%s", "This machine uses pin_mode env: set NVOLT_PKCS11_PIN to the new PIN wherever it runs pqvolt.")
	}
	return nil
}

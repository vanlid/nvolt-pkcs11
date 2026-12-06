package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/sshkey"
)

// sameKeyNote is printed once when an SSH key becomes (or is copied for) the
// machine key.
const sameKeyNote = "The same key is now used for SSH and the vault."

// pct escapes "%" for the ui helpers that format twice (Success,
// PrintKeyValue).
func pct(s string) string { return strings.ReplaceAll(s, "%", "%%") }

// readKeyFileArg resolves path to an absolute path and reads it. The file is
// only read, never written.
func readKeyFileArg(path string) (string, []byte, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", nil, err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return "", nil, fmt.Errorf("read %s: %w", abs, err)
	}
	return abs, data, nil
}

// keyFileError adds the FIDO2 pointer to an sk-* refusal; other errors pass
// through.
func keyFileError(err error) error {
	var ue *sshkey.UnsupportedError
	if errors.As(err, &ue) && (ue.SSHType == sshkey.TypeSKEd25519 || ue.SSHType == sshkey.TypeSKECDSA) {
		return fmt.Errorf("%w (pqvolt machine upgrade --sealer fido2)", err)
	}
	return err
}

// runMachineInitPrivkey creates this machine's identity from an existing
// key file: an OpenSSH key is referenced by path (never copied); a PEM RSA
// key is installed as ~/.nvolt/private_key.pem (the existing PEM flow).
func runMachineInitPrivkey(name, path string) error {
	if err := vault.ValidateMachineName(name); err != nil {
		return err
	}
	hp, err := vault.GetHomePaths()
	if err != nil {
		return err
	}
	if vault.FileExists(hp.MachineInfo) {
		return fmt.Errorf("machine already initialized (%s exists); an existing identity is never replaced", hp.MachineInfo)
	}
	abs, data, err := readKeyFileArg(path)
	if err != nil {
		return err
	}
	defer clear(data)

	if !sshkey.IsOpenSSH(data) {
		priv, err := nvcrypto.DecodePrivateKeyPEM(data)
		if err != nil {
			return fmt.Errorf("parse private key %s: %w", abs, err)
		}
		mi, err := vault.InitializeMachineWithRSAKey(name, priv)
		if err != nil {
			return err
		}
		ui.Success("Machine initialized from %s", ui.Gray(pct(abs)))
		ui.PrintKeyValue("  Machine ID", mi.ID)
		ui.PrintKeyValue("  Key type", fmt.Sprintf("rsa-%d (copied to %s)", priv.N.BitLen(), pct(hp.PrivateKey)))
		return nil
	}

	k, err := keyprovider.LoadKeyFile(abs)
	if err != nil {
		return keyFileError(err)
	}
	mi, err := vault.InitializeMachineFromKeyFile(name, abs, k.KeyType, k.SPKI)
	if err != nil {
		return err
	}
	ui.Success("Machine initialized from your SSH key")
	ui.PrintKeyValue("  Machine ID", mi.ID)
	ui.PrintKeyValue("  Key type", fmt.Sprintf("%s (from %s)", k.KeyType, k.SSHType))
	ui.PrintKeyValue("  Key file", pct(abs)+" (referenced in place, not copied)")
	ui.Info("%s pqvolt reads %s whenever it needs the key and never copies, moves or changes it.", sameKeyNote, abs)
	ui.Info("If you move the file: pqvolt rebind --software --privkey <new path>")
	ui.Info("Add it to a vault with 'pqvolt init' (or 'pqvolt init --repo org/repo'), then ask a machine with access to run: pqvolt machine grant %s -e <environment>", mi.ID)
	return nil
}

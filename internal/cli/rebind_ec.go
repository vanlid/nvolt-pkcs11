package cli

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/pinentry"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/types"
)

// isECMachine reports whether a machine's classical key is an EC key that
// can live on a PKCS#11 token (key_type p256/p384/p521).
func isECMachine(mi *types.MachineInfo) bool {
	return mi.KeyType == "p256" || mi.KeyType == "p384" || mi.KeyType == "p521"
}

// rebindECToHardware is `pqvolt rebind --pkcs11` for an EC machine (rc2
// items 19-20): it re-points the identity at the same EC key on a token
// (another module path, token label or URI), never at a different key. The
// token key must be the machine's key: same SubjectPublicKeyInfo as
// machine-info.json, same key_type, and it passes EnrollKey's checks
// (hardware-protected, ECDH self-test).
func rebindECToHardware(mi *types.MachineInfo, homePaths *vault.HomePaths) error {
	b, _ := pem.Decode([]byte(mi.PublicKey))
	if b == nil || b.Type != "PUBLIC KEY" {
		return errors.New("parse current identity public key: not a PEM PUBLIC KEY block")
	}
	module, uri, err := resolveEnrollTarget(rebindModule, rebindURI, nil)
	if err != nil {
		return err
	}
	src, key, err := keyprovider.EnrollKey(module, uri, rebindPinMode, func() (string, error) {
		return pinentry.Read(rebindPinMode)
	})
	if err != nil {
		return err
	}
	if key.KeyType != mi.KeyType || !bytes.Equal(key.SPKI, b.Bytes) {
		return fmt.Errorf("the token's public key doesn't match this machine's identity; " +
			"rebind only relocates the same key. To change to a different key, register it " +
			"with 'pqvolt machine add' and re-grant")
	}
	oldSrc := mi.KeySource
	mi.KeySource = rebindKeySource(mi.KeySource, src)
	if err := vault.SaveMachineInfo(homePaths.MachineInfo, mi); err != nil {
		return err
	}
	ui.Verbose("  Fingerprint: %s", mi.Fingerprint)
	ui.Verbose("  Module: %s", module)
	ui.Verbose("  URI: %s", uri)
	ui.Success("%s now backed by hardware (PKCS#11)", mi.ID)
	afterRebind(mi, homePaths, oldSrc)
	return nil
}

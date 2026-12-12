package cli

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/pinentry"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/sshkey"
	"github.com/iluxav/nvolt/pkg/types"
	"github.com/spf13/cobra"
)

var rebindPKCS11, rebindSoftware bool
var rebindModule, rebindURI, rebindPinMode, rebindPrivkey string

var rebindCmd = &cobra.Command{
	Use:   "rebind",
	Short: "Re-point this machine's identity between software and hardware backing (same key)",
	RunE: func(cmd *cobra.Command, args []string) error {
		return runRebind()
	},
}

func samePublicKey(a, b *rsa.PublicKey) bool {
	return a != nil && b != nil && a.N.Cmp(b.N) == 0 && a.E == b.E
}

// isNoMatchingKeyOnToken reports whether err says the requested id has no
// matching key on the token (keyprovider.ErrNoTokenKey, or the "no RSA
// private key found" error FindRSAPrivateKey produces in
// internal/pkcs11/session.go) — as opposed to other Enroll failures (wrong
// PIN, self-test failure) that should pass through unchanged.
func isNoMatchingKeyOnToken(err error) bool {
	return err != nil && (errors.Is(err, keyprovider.ErrNoTokenKey) || strings.Contains(err.Error(), "no RSA private key found"))
}

func runRebind() error {
	if rebindPKCS11 == rebindSoftware { // both or neither
		return fmt.Errorf("specify exactly one of --pkcs11 or --software")
	}
	if rebindPrivkey != "" && !rebindSoftware {
		return fmt.Errorf("--privkey is only valid with --software")
	}
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		return fmt.Errorf("no machine identity yet; use 'pqvolt init --pkcs11' or 'pqvolt join --pkcs11': %w", err)
	}
	homePaths, err := vault.GetHomePaths()
	if err != nil {
		return err
	}

	if rebindPKCS11 && isECMachine(mi) {
		// EC key (token or SSH key file) to the same EC key on a token.
		return rebindECToHardware(mi, homePaths)
	}
	if rebindPKCS11 {
		identityPub, err := nvcrypto.DecodePublicKeyPEM([]byte(mi.PublicKey))
		if err != nil {
			return fmt.Errorf("rebind --pkcs11 needs an RSA identity or an EC p256/p384/p521 one (this machine is key_type %q): %w", mi.KeyType, err)
		}
		return rebindToHardware(mi, identityPub, homePaths)
	}
	return rebindToSoftware(mi, homePaths)
}

func rebindToHardware(mi *types.MachineInfo, identityPub *rsa.PublicKey, homePaths *vault.HomePaths) error {
	module, uri, err := resolveEnrollTarget(rebindModule, rebindURI, identityPub)
	if err != nil {
		return err
	}
	// Enroll runs the on-card self-test (proves the card can decrypt) and returns
	// the card's public key + KeySource.
	src, cardPub, err := keyprovider.Enroll(module, uri, rebindPinMode, func() (string, error) {
		return pinentry.Read(rebindPinMode)
	})
	if err != nil {
		if isNoMatchingKeyOnToken(err) {
			return fmt.Errorf("no key matching this machine's identity was found on the token; " +
				"put your key on the card first (pqvolt pkcs11 import --privkey <your-key.pem> --token <label>, " +
				"or on a YubiKey: ykman piv keys import <slot> <your-key.pem>), then re-run rebind")
		}
		return err
	}
	if !samePublicKey(cardPub, identityPub) {
		return fmt.Errorf("the token's public key doesn't match this machine's identity; " +
			"rebind only relocates the same key. To change to a different key, register it " +
			"with 'pqvolt machine add' and re-grant")
	}
	oldSrc := mi.KeySource
	mi.KeySource = rebindKeySource(mi.KeySource, src)
	if err := vault.SaveMachineInfo(homePaths.MachineInfo, mi); err != nil {
		return err
	}
	// ui.Verbose is single-pass Printf (format+args, no re-parse), so
	// module/uri need no "%" escaping as %s arguments here.
	ui.Verbose("  Fingerprint: %s", mi.Fingerprint)
	ui.Verbose("  Module: %s", module)
	ui.Verbose("  URI: %s", uri)
	ui.Success("%s now backed by hardware (PKCS#11)", mi.ID)
	if n := pinNoneNotice(mi.KeySource); n != "" {
		ui.Info("%s", n)
	}
	afterRebind(mi, homePaths, oldSrc)
	return nil
}

// afterRebind deals with the key backing a rebind left behind (rc2 item
// 26): a token backing is recorded (~/.nvolt/retired/<id>.json) so `machine
// forget --retired` finds it later, and the leftovers are offered for
// deletion (asked on a terminal with pin_mode prompt, else the command is
// printed); never deleted automatically. A software key that keys the
// software pq sealer is not a leftover: the do-NOT-remove advice stays.
func afterRebind(mi *types.MachineInfo, homePaths *vault.HomePaths, oldSrc *types.KeySource) {
	if err := recordRetiredSource(mi, oldSrc, mi.KeySource, "rebind"); err != nil {
		ui.Warning("%s", fmt.Sprintf("could not record the old key backing for 'pqvolt machine forget --retired': %v", err))
	}
	if vault.FileExists(homePaths.PrivateKey) && !vault.IsKeyRefGuard(homePaths.PrivateKey) {
		for _, line := range softwareKeyAdvice(mi.KeySource, homePaths.PrivateKey) {
			ui.Info("%s", line)
		}
	}
	pinMode := ""
	if mi.KeySource != nil {
		pinMode = mi.KeySource.PinMode
	}
	if oldSrc != nil && oldSrc.Source == sourcePKCS11 && !sameTokenKey(oldSrc, mi.KeySource) {
		pinMode = oldSrc.PinMode // the old token is the one forget logs into
	}
	offerForget(mi.ID, true, pinMode)
}

// rebindKeySource is the key_source a rebind writes: next (the new classical
// key backing) with the machine's pq_sealer carried over. The pq sealer is
// independent of where the classical key lives; dropping it would make every
// v2 wrap of an upgraded machine unopenable.
func rebindKeySource(old *types.KeySource, next types.KeySource) *types.KeySource {
	if old != nil {
		next.PQSealer = old.PQSealer
		// The software sealer of a key-file machine is keyed from that key
		// file: keep its path while the seed is sealed with it.
		if next.Path == "" && next.Source == sourcePKCS11 && old.PQSealer == keyprovider.SealerSoftware {
			next.Path = old.Path
		}
	}
	return &next
}

// softwareKeyAdvice is what rebind --pkcs11 says about the software private
// key left at path. With pq_sealer software that PEM file keys the sealer of
// the ML-KEM seed, so deleting it would lose the seed (and every v2 wrap).
// Without the software sealer the file is a leftover: afterRebind offers it
// to `machine forget --retired` instead (nil here).
func softwareKeyAdvice(src *types.KeySource, path string) []string {
	if src != nil && src.PQSealer == keyprovider.SealerSoftware && src.Path == "" {
		return []string{
			fmt.Sprintf("Your software private key is still at %s.", path),
			fmt.Sprintf("do NOT remove %s: it seals your ML-KEM (post-quantum) seed (pq_sealer software); without it your v2 wraps cannot be opened.", path),
		}
	}
	return nil
}

func rebindToSoftware(mi *types.MachineInfo, homePaths *vault.HomePaths) error {
	oldSrc := mi.KeySource
	if oldSrc == nil {
		oldSrc = &types.KeySource{Source: "software"}
	}
	var pemToWrite []byte // key to install at private_key.pem (replacing a guard)
	if rebindPrivkey != "" {
		abs, data, err := readKeyFileArg(rebindPrivkey)
		if err != nil {
			return err
		}
		defer clear(data)
		if sshkey.IsOpenSSH(data) {
			return rebindToKeyFile(mi, homePaths, oldSrc, abs)
		}
		priv, err := nvcrypto.DecodePrivateKeyPEM(data)
		if err != nil {
			return fmt.Errorf("parse private key: %w", err)
		}
		if !sameIdentity(mi, &priv.PublicKey) {
			return errRebindOtherKey
		}
		switch {
		case vault.IsKeyRefGuard(homePaths.PrivateKey):
			// Key-file machine back to a PEM file: the guard makes way.
			if pemToWrite, err = nvcrypto.EncodePrivateKeyPEM(priv); err != nil {
				return fmt.Errorf("encode private key: %w", err)
			}
		case vault.FileExists(homePaths.PrivateKey):
			existing, err := os.ReadFile(homePaths.PrivateKey)
			if err != nil {
				return fmt.Errorf("read existing key: %w", err)
			}
			ep, err := nvcrypto.DecodePrivateKeyPEM(existing)
			if err != nil || !sameIdentity(mi, &ep.PublicKey) {
				return fmt.Errorf("a different private key already exists at %s — remove or relocate it first", homePaths.PrivateKey)
			}
			// existing already matches: nothing to write.
		default:
			pemBytes, err := nvcrypto.EncodePrivateKeyPEM(priv)
			if err != nil {
				return fmt.Errorf("encode private key: %w", err)
			}
			if err := vault.WriteFileAtomic(homePaths.PrivateKey, pemBytes, vault.PrivateKeyPerm); err != nil {
				return err
			}
		}
	} else {
		if vault.IsKeyFileRef(oldSrc) && !isPEMFile(homePaths.PrivateKey) {
			return fmt.Errorf("this machine's key is the key file %s (already software-backed); "+
				"to re-point it pass --privkey <new path>, to move to %s pass --privkey <PEM of the same key>",
				oldSrc.Path, homePaths.PrivateKey)
		}
		if !vault.FileExists(homePaths.PrivateKey) {
			return fmt.Errorf("no software key at %s; supply --privkey <path>", homePaths.PrivateKey)
		}
		existing, err := os.ReadFile(homePaths.PrivateKey)
		if err != nil {
			return fmt.Errorf("read existing key: %w", err)
		}
		ep, err := nvcrypto.DecodePrivateKeyPEM(existing)
		if err != nil || !sameIdentity(mi, &ep.PublicKey) {
			return fmt.Errorf("the key at %s doesn't match this machine's identity; "+
				"rebind only relocates the same key. To change to a different key, register it "+
				"with 'pqvolt machine add' and re-grant", homePaths.PrivateKey)
		}
	}
	newSrc := rebindKeySource(oldSrc, types.KeySource{Source: "software"})
	newSrc.Path = ""

	// The software sealer's key changes with the key file (PEM text vs
	// canonical key material): re-seal the pq seed. Unseal first, while the
	// old key is still in place.
	seed, err := unsealForRebind(mi.ID, oldSrc, newSrc)
	if err != nil {
		return err
	}
	defer clear(seed)
	if pemToWrite != nil {
		if err := os.RemoveAll(homePaths.PrivateKey); err != nil {
			return fmt.Errorf("remove %s: %w", homePaths.PrivateKey, err)
		}
		if err := vault.WriteFileAtomic(homePaths.PrivateKey, pemToWrite, vault.PrivateKeyPerm); err != nil {
			return err
		}
	}
	if err := commitRebind(mi, homePaths, newSrc, seed); err != nil {
		return err
	}
	ui.Verbose("  Fingerprint: %s", mi.Fingerprint)
	ui.Verbose("  Key path: %s", homePaths.PrivateKey)
	ui.Success("%s now backed by software", mi.ID)
	afterRebind(mi, homePaths, oldSrc)
	return nil
}

var errRebindOtherKey = fmt.Errorf("that key's public key doesn't match this machine's identity; " +
	"rebind only relocates the same key. To change to a different key, register it " +
	"with 'pqvolt machine add' and re-grant")

// rebindToKeyFile points a machine at an OpenSSH key file holding its key:
// key_source {software, path}. The file is only read.
func rebindToKeyFile(mi *types.MachineInfo, homePaths *vault.HomePaths, oldSrc *types.KeySource, abs string) error {
	k, err := keyprovider.LoadKeyFile(abs)
	if err != nil {
		return keyFileError(err)
	}
	if !sameIdentitySPKI(mi, k.SPKI) {
		return errRebindOtherKey
	}
	guard := false
	keptCopy := false
	switch {
	case vault.IsKeyRefGuard(homePaths.PrivateKey):
		guard = true
	case vault.FileExists(homePaths.PrivateKey):
		existing, err := os.ReadFile(homePaths.PrivateKey)
		if err != nil {
			return fmt.Errorf("read existing key: %w", err)
		}
		ep, err := nvcrypto.DecodePrivateKeyPEM(existing)
		if err != nil || !sameIdentity(mi, &ep.PublicKey) {
			return fmt.Errorf("a different private key already exists at %s — remove or relocate it first", homePaths.PrivateKey)
		}
		keptCopy = true // the same key; older builds keep working with it
	default:
		guard = true
	}
	newSrc := rebindKeySource(oldSrc, types.KeySource{Source: "software", Path: abs})
	seed, err := unsealForRebind(mi.ID, oldSrc, newSrc)
	if err != nil {
		return err
	}
	defer clear(seed)
	if guard {
		if err := vault.WriteKeyRefGuard(homePaths.PrivateKey, abs); err != nil {
			return err
		}
	}
	if err := commitRebind(mi, homePaths, newSrc, seed); err != nil {
		return err
	}
	ui.Verbose("  Fingerprint: %s", mi.Fingerprint)
	ui.Success("%s now backed by the key file %s", mi.ID, pct(abs))
	ui.Info("%s pqvolt reads %s whenever it needs the key and never copies, moves or changes it.", sameKeyNote, abs)
	if keptCopy {
		ui.Info("%s still holds a copy of the same key; you may remove it once this works.", homePaths.PrivateKey)
	}
	afterRebind(mi, homePaths, oldSrc)
	return nil
}

// isPEMFile reports whether path is a regular file (not the key-file guard).
func isPEMFile(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular()
}

// sameIdentity reports whether pub is this machine's identity key.
func sameIdentity(mi *types.MachineInfo, pub *rsa.PublicKey) bool {
	der, err := x509.MarshalPKIXPublicKey(pub)
	return err == nil && sameIdentitySPKI(mi, der)
}

// sameIdentitySPKI compares spki with the machine's public key (any type).
func sameIdentitySPKI(mi *types.MachineInfo, spki []byte) bool {
	blk, _ := pem.Decode([]byte(mi.PublicKey))
	return blk != nil && len(spki) > 0 && bytes.Equal(blk.Bytes, spki)
}

// unsealForRebind returns the pq seed when the rebind changes the software
// sealer's key (PEM file <-> key file), else nil. It must run before the old
// key is moved out of the way.
func unsealForRebind(id string, oldSrc, newSrc *types.KeySource) ([]byte, error) {
	if oldSrc.PQSealer != keyprovider.SealerSoftware || (oldSrc.Path == "") == (newSrc.Path == "") {
		return nil, nil
	}
	seed, err := keyprovider.UnsealSeed(id, oldSrc)
	if err != nil {
		return nil, fmt.Errorf("re-seal the pq seed for the new key location: %w", err)
	}
	return seed, nil
}

// commitRebind writes the re-sealed seed (when seed != nil) and the new key
// source. The old sealed blob is put back if machine-info.json cannot be
// written.
func commitRebind(mi *types.MachineInfo, homePaths *vault.HomePaths, newSrc *types.KeySource, seed []byte) error {
	var restore func()
	republish := false
	if seed != nil {
		sealedPath, err := keyprovider.SealedPath(mi.ID)
		if err != nil {
			return err
		}
		oldBlob, err := os.ReadFile(sealedPath)
		if err != nil {
			return err
		}
		// SealerFor reads the key file's identity from machine-info.json,
		// which still names this machine's key (only the location changes).
		s, err := keyprovider.SealerFor(mi.ID, newSrc)
		if err != nil {
			return fmt.Errorf("re-seal the pq seed: %w", err)
		}
		// A machine whose sealed seed is published keeps a bound blob, so
		// `machine upgrade` can publish the re-sealed copy (item 20G).
		var blob []byte
		var want *seal.Binding
		if mi.PQ != nil && mi.PQ.SealedSeed != nil {
			want = &seal.Binding{MachineID: mi.ID, PQFingerprint: mi.PQ.Fingerprint}
			blob, err = seal.SealSeedBound(s, seed, *want)
		} else {
			blob, err = seal.SealSeed(s, seed)
		}
		if err == nil {
			var back []byte
			back, err = seal.UnsealSeedAny(s, blob, want)
			if err == nil && !bytes.Equal(back, seed) {
				err = fmt.Errorf("seed mismatch")
			}
			clear(back)
		}
		keyprovider.CloseSealer(s)
		if err != nil {
			return fmt.Errorf("re-seal the pq seed: %w", err)
		}
		if err := seal.WriteSealed(sealedPath, blob); err != nil {
			return fmt.Errorf("write %s: %w", sealedPath, err)
		}
		restore = func() { _ = seal.WriteSealed(sealedPath, oldBlob) }
		if want != nil {
			pub, err := keyprovider.PublishedSealedSeed(blob)
			if err != nil {
				restore()
				return err
			}
			mi.PQ.SealedSeed = pub
			republish = true
		}
	}
	mi.KeySource = newSrc
	if err := vault.SaveMachineInfo(homePaths.MachineInfo, mi); err != nil {
		if restore != nil {
			restore()
		}
		return err
	}
	if republish {
		ui.Info("%s", "The pq seed was re-sealed for the new key location; run `pqvolt machine upgrade` to publish the new sealed copy to the vaults (the old published copy no longer unseals).")
	}
	return nil
}

func init() {
	rebindCmd.Flags().BoolVar(&rebindPKCS11, "pkcs11", false, "Re-point to a PKCS#11 token (sw->hw)")
	rebindCmd.Flags().BoolVar(&rebindSoftware, "software", false, "Re-point to a software key file (hw->sw)")
	rebindCmd.Flags().StringVar(&rebindModule, "pkcs11-module", "", "Path to PKCS#11 module (.so) (with --pkcs11)")
	rebindCmd.Flags().StringVar(&rebindURI, "pkcs11-uri", "", "PKCS#11 URI of the key (with --pkcs11)")
	rebindCmd.Flags().StringVar(&rebindPinMode, "pkcs11-pin-mode", "prompt", "How to obtain the PIN (with --pkcs11)")
	rebindCmd.Flags().StringVar(&rebindPrivkey, "privkey", "", "With --software: private-key PEM to install, or an OpenSSH key to reference in place (never copied)")
	rootCmd.AddCommand(rebindCmd)
}

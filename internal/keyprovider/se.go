package keyprovider

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/types"
)

// sealerWithDelete is a sealer whose external state (a keychain item) can be
// removed again, so a failed `machine init` leaves nothing behind.
type sealerWithDelete interface {
	seal.Sealer
	Delete() error
}

// Platform hooks; tests swap them for software stand-ins.
var (
	newSEKey          = NewSecureEnclaveKey
	openSEKey         = OpenSecureEnclaveKey
	keychainSealerFor = newKeychainSealer
)

// seBlobFileMode is the permission of a Secure Enclave key blob.
const seBlobFileMode = 0o600

// SEBlobPath is where this machine's Secure Enclave key blob lives:
// <nvolt root>/se/<machineID>.key (~/.nvolt/se/<id>.key by default).
func SEBlobPath(machineID string) (string, error) {
	hp, err := vault.GetHomePaths()
	if err != nil {
		return "", err
	}
	return filepath.Join(hp.Root, "se", machineID+".key"), nil
}

// InitSecureEnclaveMachine creates this machine's identity for `pqvolt machine
// init --key-type p256 --secure-enclave` in one go:
//
//  1. a P-256 key in the Secure Enclave (blob at ~/.nvolt/se/<id>.key, 0600),
//  2. an ML-KEM-768 seed stored in the login keychain (service nvolt-pq,
//     account <id>) with its reference at ~/.nvolt/pq/<id>.sealed,
//  3. machine-info.json with key_type p256, key_source {secure-enclave,
//     pq_sealer keychain} and the pq block.
//
// Any failure undoes the earlier steps (keychain item, sealed file, SE blob),
// so there is never a half machine. An existing identity is never replaced.
func InitSecureEnclaveMachine(customName string) (mi *types.MachineInfo, err error) {
	if err := vault.ValidateMachineName(customName); err != nil {
		return nil, err
	}
	hp, err := vault.GetHomePaths()
	if err != nil {
		return nil, err
	}
	if vault.FileExists(hp.MachineInfo) {
		return nil, fmt.Errorf("machine already initialized: %s exists (remove the identity first to create a new one)", hp.MachineInfo)
	}

	var undo []func()
	defer func() {
		if err != nil {
			for i := len(undo) - 1; i >= 0; i-- {
				undo[i]()
			}
		}
	}()

	if err := vault.InitializeHomeDirectory(); err != nil {
		return nil, fmt.Errorf("failed to initialize home directory: %w", err)
	}
	seDir := filepath.Join(hp.Root, "se")
	if err := os.MkdirAll(seDir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create %s: %w", seDir, err)
	}
	// The final blob name needs the machine id, which needs the public key:
	// create under a temporary name, rename once the id is known.
	rnd := make([]byte, 6)
	if _, err := rand.Read(rnd); err != nil {
		return nil, err
	}
	tmp := filepath.Join(seDir, ".new-"+hex.EncodeToString(rnd)+".key")
	ck, der, err := newSEKey(tmp)
	if err != nil {
		os.Remove(tmp)
		return nil, err
	}
	blobPath := tmp
	undo = append(undo, func() { os.Remove(blobPath) })
	if err := os.Chmod(tmp, seBlobFileMode); err != nil {
		return nil, err
	}
	if err := checkSEKey(ck, der); err != nil {
		return nil, err
	}

	fp := hybrid.Fingerprint(der)
	hostname, herr := os.Hostname()
	if herr != nil {
		hostname = "unknown"
	}
	id := vault.GenerateMachineID(customName, hostname, fp)
	final, err := SEBlobPath(id)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(final); err == nil {
		return nil, fmt.Errorf("%s already exists; refusing to replace a Secure Enclave key", final)
	}
	if err := os.Rename(tmp, final); err != nil {
		return nil, err
	}
	blobPath = final

	sealedPath, err := SealedPath(id)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(sealedPath); err == nil {
		return nil, fmt.Errorf("%s already exists; refusing to replace a sealed seed", sealedPath)
	}

	seed, err := hybrid.GenerateMLKEMSeed()
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	_, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		return nil, err
	}
	s, err := keychainSealerFor(id)
	if err != nil {
		return nil, err
	}
	blob, err := seal.SealSeed(s, seed)
	if err != nil {
		return nil, err
	}
	undo = append(undo, func() { _ = s.Delete() })
	got, err := seal.UnsealSeed(s, blob)
	if err != nil {
		return nil, fmt.Errorf("keychain sealer round trip: %w", err)
	}
	same := bytes.Equal(got, seed)
	clear(got)
	if !same {
		return nil, errors.New("keychain sealer round trip returned a different seed")
	}
	if err := seal.WriteSealed(sealedPath, blob); err != nil {
		return nil, fmt.Errorf("failed to write %s: %w", sealedPath, err)
	}
	undo = append(undo, func() { os.Remove(sealedPath) })

	mi = &types.MachineInfo{
		ID:          id,
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		Fingerprint: fp,
		Hostname:    hostname,
		Description: fmt.Sprintf("Machine: %s (Secure Enclave)", hostname),
		CreatedAt:   time.Now(),
		KeySource:   &types.KeySource{Source: types.KeySourceSecureEnclave, PQSealer: SealerKeychain},
		KeyType:     "p256",
		PQ: &types.PQInfo{
			Alg:         model.AlgMLKEM,
			PublicKey:   base64.StdEncoding.EncodeToString(ek),
			Fingerprint: hybrid.Fingerprint(ek),
			Sealer:      SealerKeychain,
		},
	}
	if err := vault.SaveMachineInfo(hp.MachineInfo, mi); err != nil {
		return nil, err
	}
	return mi, nil
}

// checkSEKey proves the new key works before it becomes the identity: an
// ECDH with an ephemeral software key must match on both sides.
func checkSEKey(ck hybrid.ClassicalKey, der []byte) error {
	pub, err := p256FromDER(der)
	if err != nil {
		return err
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	want, err := eph.ECDH(pub)
	if err != nil {
		return err
	}
	got, err := ck.Recover(eph.PublicKey().Bytes())
	if err != nil {
		return fmt.Errorf("Secure Enclave key self-test: %w", err)
	}
	defer clear(got)
	if !bytes.Equal(got, want) {
		return errors.New("Secure Enclave key self-test: ECDH result differs from the public key's")
	}
	return nil
}

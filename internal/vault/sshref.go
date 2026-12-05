package vault

import (
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/types"
)

// KeyRefReadme is the file inside the ~/.nvolt/private_key.pem guard
// directory of a machine whose key is a referenced key file (an SSH key).
const KeyRefReadme = "README-pqvolt.txt"

// IsKeyFileRef reports whether src is a software key source that references
// an existing private key file by path (key_source.path).
func IsKeyFileRef(src *types.KeySource) bool {
	return src != nil && (src.Source == "" || src.Source == "software") && src.Path != ""
}

// IsKeyRefGuard reports whether path (~/.nvolt/private_key.pem) is the guard
// directory written for a referenced key file, not a key.
func IsKeyRefGuard(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.IsDir()
}

// WriteKeyRefGuard makes privateKeyPath (~/.nvolt/private_key.pem) a
// directory holding KeyRefReadme, which names the referenced key file.
//
// Why a directory: builds before key_source.path read private_key.pem for
// every software machine (and the software pq sealer hashes its bytes); with
// no file there they would treat the machine as uninitialized and create a
// new identity over machine-info.json. A directory exists (so they see an
// initialized machine and never create one), and reading it fails, so they
// stop with an error naming private_key.pem instead of using a wrong key.
// An existing directory gets its README rewritten; an existing file is an
// error (the caller decides what a key file there means).
func WriteKeyRefGuard(privateKeyPath, keyFile string) error {
	if st, err := os.Stat(privateKeyPath); err == nil && !st.IsDir() {
		return fmt.Errorf("%s already exists", privateKeyPath)
	}
	if err := os.MkdirAll(privateKeyPath, DirPerm); err != nil {
		return fmt.Errorf("create %s: %w", privateKeyPath, err)
	}
	text := fmt.Sprintf(`This is not a key. This machine's private key is the existing key file

    %s

which pqvolt reads in place (it is never copied, moved or rewritten; the same
key is used for SSH and the vault). This folder exists so that older
pqvolt/nvolt builds, which only know ~/.nvolt/private_key.pem, stop with an
error instead of creating or using another key. Do not remove it.

If the key file moves, re-point the machine:
    pqvolt rebind --software --privkey <new path>
`, keyFile)
	return WriteFileAtomic(filepath.Join(privateKeyPath, KeyRefReadme), []byte(text), FilePerm)
}

// InitializeMachineFromKeyFile creates this machine's identity from an
// existing private key file referenced by path (an SSH key, already parsed
// and converted by the caller): key_source {software, path}, key_type and
// the converted public key (SPKI DER). Nothing is copied: the key file is
// read again on every use. ~/.nvolt/private_key.pem becomes the guard
// directory (WriteKeyRefGuard). An existing identity is never replaced.
func InitializeMachineFromKeyFile(customName, keyFile, keyType string, spki []byte) (*types.MachineInfo, error) {
	if err := ValidateMachineName(customName); err != nil {
		return nil, err
	}
	if !filepath.IsAbs(keyFile) {
		return nil, fmt.Errorf("key file path %q must be absolute", keyFile)
	}
	if len(spki) == 0 || keyType == "" {
		return nil, errors.New("key file identity without a public key or key type")
	}
	homePaths, err := GetHomePaths()
	if err != nil {
		return nil, err
	}
	if FileExists(homePaths.MachineInfo) {
		return nil, fmt.Errorf("machine already initialized: %s exists; an existing identity is never replaced", homePaths.MachineInfo)
	}
	if _, err := os.Lstat(homePaths.PrivateKey); err == nil {
		return nil, fmt.Errorf("machine already initialized: %s exists", homePaths.PrivateKey)
	}
	if err := InitializeHomeDirectory(); err != nil {
		return nil, fmt.Errorf("failed to initialize home directory: %w", err)
	}

	fp := hybrid.Fingerprint(spki)
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}
	mi := &types.MachineInfo{
		ID:          GenerateMachineID(customName, hostname, fp),
		PublicKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})),
		Fingerprint: fp,
		Hostname:    hostname,
		Description: fmt.Sprintf("Machine: %s", hostname),
		CreatedAt:   time.Now(),
		KeySource:   &types.KeySource{Source: "software", Path: keyFile},
		KeyType:     keyType,
	}
	// Guard first: machine-info.json must never exist without it.
	if err := WriteKeyRefGuard(homePaths.PrivateKey, keyFile); err != nil {
		return nil, err
	}
	if err := SaveMachineInfo(homePaths.MachineInfo, mi); err != nil {
		_ = os.RemoveAll(homePaths.PrivateKey)
		return nil, fmt.Errorf("failed to save machine info: %w", err)
	}
	return mi, nil
}

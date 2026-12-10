package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/pkg/core/machineid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// InitializeMachine creates a new machine keypair and stores it in ~/.nvolt
// customName is an optional custom name for the machine (empty string for auto-generated)
func InitializeMachine(customName string) (*types.MachineInfo, error) {
	return initializeMachine(customName, nil)
}

// InitializeMachineWithRSAKey creates this machine's identity from an
// existing RSA private key (a PEM file given to `machine init --privkey`),
// stored as ~/.nvolt/private_key.pem like a generated one.
func InitializeMachineWithRSAKey(customName string, priv *crypto.RSAPrivateKey) (*types.MachineInfo, error) {
	if priv == nil {
		return nil, fmt.Errorf("no private key")
	}
	if err := crypto.ValidateRSAKey(priv); err != nil {
		return nil, err
	}
	return initializeMachine(customName, priv)
}

func initializeMachine(customName string, privateKey *crypto.RSAPrivateKey) (*types.MachineInfo, error) {
	if err := ValidateMachineName(customName); err != nil {
		return nil, err
	}
	homePaths, err := GetHomePaths()
	if err != nil {
		return nil, err
	}

	// Check if machine already initialized
	if FileExists(homePaths.PrivateKey) {
		return nil, fmt.Errorf("machine already initialized: %s exists", homePaths.PrivateKey)
	}

	// Ensure home directory exists
	if err := InitializeHomeDirectory(); err != nil {
		return nil, fmt.Errorf("failed to initialize home directory: %w", err)
	}

	// Generate keypair
	if privateKey == nil {
		privateKey, err = crypto.GenerateRSAKeypair()
		if err != nil {
			return nil, fmt.Errorf("failed to generate keypair: %w", err)
		}
	}

	publicKey := &privateKey.PublicKey

	// Encode private key
	privateKeyPEM, err := crypto.EncodePrivateKeyPEM(privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to encode private key: %w", err)
	}

	// Encode public key
	publicKeyPEM, err := crypto.EncodePublicKeyPEM(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to encode public key: %w", err)
	}

	// Generate fingerprint
	fingerprint, err := crypto.GenerateFingerprint(publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to generate fingerprint: %w", err)
	}

	// Get hostname
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown"
	}

	// Create machine info
	machineInfo := &types.MachineInfo{
		ID:          GenerateMachineID(customName, hostname, fingerprint),
		PublicKey:   string(publicKeyPEM),
		Fingerprint: fingerprint,
		Hostname:    hostname,
		Description: fmt.Sprintf("Machine: %s", hostname),
		CreatedAt:   time.Now(),
	}

	// Save private key with restricted permissions
	if err := WriteFileAtomic(homePaths.PrivateKey, privateKeyPEM, PrivateKeyPerm); err != nil {
		return nil, fmt.Errorf("failed to save private key: %w", err)
	}

	// Save machine info
	if err := SaveMachineInfo(homePaths.MachineInfo, machineInfo); err != nil {
		// Clean up private key on error (use secure delete for sensitive key material)
		if cleanupErr := SecureDeleteFile(homePaths.PrivateKey); cleanupErr != nil {
			// Log cleanup failure but return original error
			return nil, fmt.Errorf("failed to save machine info: %w (WARNING: private key cleanup also failed: %v)", err, cleanupErr)
		}
		return nil, fmt.Errorf("failed to save machine info: %w", err)
	}

	return machineInfo, nil
}

// LoadMachineInfo loads the current machine's info from ~/.nvolt
func LoadMachineInfo() (*types.MachineInfo, error) {
	homePaths, err := GetHomePaths()
	if err != nil {
		return nil, err
	}

	return LoadMachineInfoFromFile(homePaths.MachineInfo)
}

// LoadMachineInfoFromFile loads machine info from a specific file
func LoadMachineInfoFromFile(path string) (*types.MachineInfo, error) {
	data, err := ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read machine info: %w", err)
	}

	var machineInfo types.MachineInfo
	if err := json.Unmarshal(data, &machineInfo); err != nil {
		return nil, fmt.Errorf("failed to parse machine info: %w", err)
	}

	return &machineInfo, nil
}

// SaveMachineInfo saves machine info to a file
func SaveMachineInfo(path string, machineInfo *types.MachineInfo) error {
	machineInfo = withFIDO2PINDecision(path, machineInfo)
	data, err := json.MarshalIndent(machineInfo, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal machine info: %w", err)
	}

	if err := WriteFileAtomic(path, data, FilePerm); err != nil {
		return fmt.Errorf("failed to write machine info: %w", err)
	}

	return nil
}

// LoadPrivateKey loads the machine's private key from ~/.nvolt
func LoadPrivateKey() (*crypto.RSAPrivateKey, error) {
	homePaths, err := GetHomePaths()
	if err != nil {
		return nil, err
	}

	privateKeyPEM, err := ReadFile(homePaths.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to read private key: %w", err)
	}

	privateKey, err := crypto.DecodePrivateKeyPEM(privateKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to decode private key: %w", err)
	}

	return privateKey, nil
}

// ValidateMachineName rejects a machine name that could escape the
// directories its machine ID names files in (machines/<id>.json,
// se/<id>.key, pq/<id>.sealed): path separators, "..", and control
// characters. The empty name (auto-generated) is fine. The rule lives in
// pkg/core/machineid, shared with the mobile apps.
func ValidateMachineName(name string) error { return machineid.Validate(name) }

// GenerateMachineID generates a machine ID from custom name, hostname and
// fingerprint: customName-<7-char suffix>, else m-hostname-<suffix> (see
// pkg/core/machineid.Generate, shared with the mobile apps).
func GenerateMachineID(customName, hostname, fingerprint string) string {
	return machineid.Generate(customName, hostname, fingerprint)
}

// AddMachineToVault adds a new machine's public key to the vault
// Uses unified paths - works identically in both local and global modes
// (refuses an existing machine).
func AddMachineToVault(paths *Paths, machineInfo *types.MachineInfo) error {
	// Ensure machines directory exists
	if err := ensureDir(paths.Machines, DirPerm); err != nil {
		return fmt.Errorf("failed to create machines directory: %w", err)
	}

	// A signed vault's machine files are self-signed (PublishMachineSigned).
	if vaultops.IsSigned(coreVault(paths)) {
		return errors.New("add machine: signed vault: use PublishMachineSigned")
	}
	// The core writes machines/<id>.json and, for a P-256 or pq machine, the
	// fail-closed hybrid marker first. An unsigned vault never carries the
	// signing block (release 1.0.25.4) that machine-info.json may hold.
	return coreVault(paths).AddMachine(publicMachineInfo(machineInfo))
}

// publicMachineInfo is machineInfo as it goes into a shared vault:
// key_source.path is a local file path (this machine's SSH key) and
// key_source.fido2_pin a local PIN-entry preference: they mean nothing
// elsewhere and stay out of the shared vault. The signing block is dropped
// too (PublishMachineSigned adds it back in signed vaults).
func publicMachineInfo(machineInfo *types.MachineInfo) *types.MachineInfo {
	if machineInfo == nil {
		return nil
	}
	m := *machineInfo
	if m.KeySource != nil && (m.KeySource.Path != "" || m.KeySource.FIDO2PIN != "") {
		src := *m.KeySource
		src.Path = ""
		src.FIDO2PIN = ""
		m.KeySource = &src
	}
	m.Signing = nil
	return &m
}

// PublishMachineSigned writes this machine's self-signed machine file into a
// signed vault (release 1.0.25.4): mi as AddMachineToVault would publish it
// (no key_source.path / fido2_pin) plus its signing block, keeping fields of
// an existing file that this binary does not know (as PublishMachinePQ
// does), then signed by the machine's signing key (members.SignMachineFile)
// for vaultID. The result is verified before it is written.
func PublishMachineSigned(paths *Paths, mi *types.MachineInfo, signer *sign.PrivateKey, vaultID string) error {
	if mi == nil || mi.Signing == nil {
		return errors.New("publish machine: no signing block")
	}
	if signer == nil || members.PublicOf(signer.Public()) != mi.Signing.Public {
		return errors.New("publish machine: the signing key is not the machine's signing key")
	}
	pub := publicMachineInfo(mi)
	pub.Signing = mi.Signing
	b, err := json.Marshal(pub)
	if err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(b, &fields); err != nil {
		return err
	}
	p := paths.GetMachineInfoPath(mi.ID)
	if old, err := os.ReadFile(p); err == nil {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(old, &raw); err != nil {
			return fmt.Errorf("failed to parse %s: %w", p, err)
		}
		var id string
		if err := json.Unmarshal(raw["id"], &id); err != nil || id != mi.ID {
			return fmt.Errorf("%s does not describe machine '%s'", p, mi.ID)
		}
		for k, v := range raw {
			if _, known := fields[k]; known || k == "sig" || knownMachineField[k] {
				continue
			}
			fields[k] = v
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return err
	}
	data, err := members.SignMachineFile(raw, mi.ID, signer, vaultID)
	if err != nil {
		return err
	}
	if _, _, err := members.VerifyMachineFile(data, mi.ID, vaultID); err != nil {
		return fmt.Errorf("publish machine: refusing to write a machine file that does not verify: %w", err)
	}
	if err := ensureDir(paths.Machines, DirPerm); err != nil {
		return fmt.Errorf("failed to create machines directory: %w", err)
	}
	return WriteFileAtomic(p, data, FilePerm)
}

// knownMachineField are the machine file members this binary writes; an
// old file's value of one of them that the new content omits (an empty
// optional field) must not come back.
var knownMachineField = map[string]bool{
	"id": true, "public_key": true, "fingerprint": true, "hostname": true, "description": true,
	"created_at": true, "key_source": true, "key_type": true, "pq": true, "signing": true,
}

// RemoveMachineFromVault removes a machine from the vault
// Uses unified paths - works identically in both local and global modes
func RemoveMachineFromVault(paths *Paths, machineID string) error {
	machinePath := paths.GetMachineInfoPath(machineID)

	// Remove machine info
	if err := DeleteFile(machinePath); err != nil {
		return fmt.Errorf("failed to remove machine info: %w", err)
	}

	// Remove wrapped keys from all environments
	envDirs, err := ListDirs(paths.Secrets)
	if err == nil {
		for _, envDir := range envDirs {
			envName := GetDirName(envDir)
			wrappedKeyPath := paths.GetWrappedKeyPath(envName, machineID)
			if err := DeleteFile(wrappedKeyPath); err != nil {
				// Wrapped key might not exist, that's okay
				if !os.IsNotExist(err) {
					return fmt.Errorf("failed to remove wrapped key for environment '%s': %w", envName, err)
				}
			}
		}
	}

	return nil
}

// ListMachines lists all machines in the vault
// Uses unified paths - works identically in both local and global modes.
// The hybrid marker and files that are not machines are skipped; RSA and
// P-256 machines are both listed (no public-key parsing here).
func ListMachines(paths *Paths) ([]*types.MachineInfo, error) {
	machines, err := coreVault(paths).ListMachines()
	if err != nil {
		return nil, fmt.Errorf("failed to list machines: %w", err)
	}
	return machines, nil
}

// GetCurrentMachineID returns the current machine's ID
func GetCurrentMachineID() (string, error) {
	machineInfo, err := LoadMachineInfo()
	if err != nil {
		return "", err
	}
	return machineInfo.ID, nil
}

// PublishMachinePQ sets the pq block of machines/<machineID>.json (the
// machine must already be in the vault). Other fields, including ones this
// binary does not know, are kept as they are. The fail-closed hybrid marker
// is written first, so old binaries never see a pq machine without it.
func PublishMachinePQ(paths *Paths, machineID string, pq *types.PQInfo) error {
	if pq == nil {
		return fmt.Errorf("publish pq: no pq block")
	}
	if vaultops.IsSigned(coreVault(paths)) {
		return errors.New("publish pq: signed vault: use PublishMachineSigned")
	}
	p := paths.GetMachineInfoPath(machineID)
	data, err := ReadFile(p)
	if err != nil {
		return fmt.Errorf("machine '%s' not found in vault: %w", machineID, err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("failed to parse %s: %w", p, err)
	}
	var id string
	if err := json.Unmarshal(raw["id"], &id); err != nil || id != machineID {
		return fmt.Errorf("%s does not describe machine '%s'", p, machineID)
	}
	pqJSON, err := json.Marshal(pq)
	if err != nil {
		return err
	}
	raw["pq"] = pqJSON
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	if err := vaultops.EnsureMarker(paths.Machines); err != nil {
		return fmt.Errorf("failed to write hybrid marker: %w", err)
	}
	if err := WriteFileAtomic(p, out, FilePerm); err != nil {
		return fmt.Errorf("failed to write machine info: %w", err)
	}
	return nil
}

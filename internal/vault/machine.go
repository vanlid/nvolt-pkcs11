package vault

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// InitializeMachine creates a new machine keypair and stores it in ~/.nvolt
// customName is an optional custom name for the machine (empty string for auto-generated)
func InitializeMachine(customName string) (*types.MachineInfo, error) {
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
	privateKey, err := crypto.GenerateRSAKeypair()
	if err != nil {
		return nil, fmt.Errorf("failed to generate keypair: %w", err)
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
// characters. The empty name (auto-generated) is fine.
func ValidateMachineName(name string) error {
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return fmt.Errorf("invalid machine name %q: must not contain '/', '\\' or '..'", name)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return fmt.Errorf("invalid machine name %q: must not contain control characters", name)
		}
	}
	return nil
}

// GenerateMachineID generates a machine ID from custom name, hostname, and fingerprint
// If customName is provided, it uses: customName-{6char-unique-id}
// Otherwise falls back to: m-hostname-{6char-unique-id}
func GenerateMachineID(customName, hostname, fingerprint string) string {
	// Generate unique suffix from fingerprint (6-7 characters)
	uniqueSuffix := ""
	if len(fingerprint) > 7 {
		// Remove "SHA256:" prefix and get first 7 chars of the hash
		fpHash := fingerprint[7:] // Skip "SHA256:"
		if len(fpHash) >= 7 {
			// Replace any characters that are invalid in filenames
			safeFpHash := ""
			for _, ch := range fpHash[:7] {
				if ch == '/' || ch == '\\' || ch == ':' {
					safeFpHash += "_"
				} else {
					safeFpHash += string(ch)
				}
			}
			uniqueSuffix = safeFpHash
		}
	}

	// If no unique suffix, use timestamp
	if uniqueSuffix == "" {
		uniqueSuffix = fmt.Sprintf("%d", time.Now().Unix()%1000000)
	}

	// If custom name provided, use it
	if customName != "" {
		return fmt.Sprintf("%s-%s", customName, uniqueSuffix)
	}

	// Otherwise use hostname-based default
	if hostname == "" || hostname == "unknown" {
		return fmt.Sprintf("m-%s", uniqueSuffix)
	}

	return fmt.Sprintf("m-%s-%s", hostname, uniqueSuffix)
}

// AddMachineToVault adds a new machine's public key to the vault
// Uses unified paths - works identically in both local and global modes
// (refuses an existing machine).
func AddMachineToVault(paths *Paths, machineInfo *types.MachineInfo) error {
	// Ensure machines directory exists
	if err := ensureDir(paths.Machines, DirPerm); err != nil {
		return fmt.Errorf("failed to create machines directory: %w", err)
	}

	// The core writes machines/<id>.json and, for a P-256 or pq machine, the
	// fail-closed hybrid marker first.
	return coreVault(paths).AddMachine(machineInfo)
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

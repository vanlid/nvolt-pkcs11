package vault

import (
	"bufio"
	stdcrypto "crypto"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// ParseEnvFile parses a .env file into a map of key-value pairs
func ParseEnvFile(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()

	envVars := make(map[string]string)
	scanner := bufio.NewScanner(file)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Parse KEY=VALUE
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid format at line %d: %s", lineNum, line)
		}

		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])

		// Remove quotes if present
		value = strings.Trim(value, "\"'")

		if key == "" {
			return nil, fmt.Errorf("empty key at line %d", lineNum)
		}

		envVars[key] = value
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading file: %w", err)
	}

	return envVars, nil
}

// ParseKeyValuePairs parses command-line KEY=VALUE pairs
func ParseKeyValuePairs(pairs []string) (map[string]string, error) {
	envVars := make(map[string]string)

	for _, pair := range pairs {
		parts := strings.SplitN(pair, "=", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid key=value format: %s", pair)
		}

		key := strings.TrimSpace(parts[0])
		value := parts[1] // Don't trim value to preserve spaces

		if key == "" {
			return nil, fmt.Errorf("empty key in: %s", pair)
		}

		envVars[key] = value
	}

	return envVars, nil
}

// EncryptSecret encrypts a secret value using the master key
func EncryptSecret(masterKey []byte, value string) (*types.EncryptedSecret, error) {
	plaintext := []byte(value)

	ciphertext, nonce, err := crypto.EncryptAESGCM(masterKey, plaintext)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt: %w", err)
	}

	return &types.EncryptedSecret{
		Version: 2,
		Data:    base64.StdEncoding.EncodeToString(ciphertext),
		Nonce:   base64.StdEncoding.EncodeToString(nonce),
		Tag:     "", // Tag is included in ciphertext with GCM
	}, nil
}

// DecryptSecret decrypts a secret value using the master key
func DecryptSecret(masterKey []byte, encrypted *types.EncryptedSecret) (string, error) {
	if encrypted.Version != 2 {
		return "", fmt.Errorf("unsupported secret version: %d", encrypted.Version)
	}

	ciphertext, err := base64.StdEncoding.DecodeString(encrypted.Data)
	if err != nil {
		return "", fmt.Errorf("failed to decode ciphertext: %w", err)
	}

	nonce, err := base64.StdEncoding.DecodeString(encrypted.Nonce)
	if err != nil {
		return "", fmt.Errorf("failed to decode nonce: %w", err)
	}

	plaintext, err := crypto.DecryptAESGCM(masterKey, ciphertext, nonce)
	if err != nil {
		return "", fmt.Errorf("failed to decrypt: %w", err)
	}

	return string(plaintext), nil
}

// SaveEncryptedSecret saves an encrypted secret to a file
func SaveEncryptedSecret(paths *Paths, environment, key string, encrypted *types.EncryptedSecret) error {
	// Ensure secrets directory exists
	if err := EnsureSecretsDir(paths, environment); err != nil {
		return err
	}

	secretPath := paths.GetSecretFilePath(environment, key)

	data, err := json.MarshalIndent(encrypted, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal secret: %w", err)
	}

	if err := WriteFileAtomic(secretPath, data, FilePerm); err != nil {
		return fmt.Errorf("failed to write secret: %w", err)
	}

	return nil
}

// LoadEncryptedSecret loads an encrypted secret from a file
func LoadEncryptedSecret(paths *Paths, environment, key string) (*types.EncryptedSecret, error) {
	secretPath := paths.GetSecretFilePath(environment, key)

	data, err := ReadFile(secretPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read secret: %w", err)
	}

	var encrypted types.EncryptedSecret
	if err := json.Unmarshal(data, &encrypted); err != nil {
		return nil, fmt.Errorf("failed to parse secret: %w", err)
	}

	return &encrypted, nil
}

// coreVault maps the CLI's Paths onto the shared core's vault view. The
// project name binds v2 wraps: it is the project dir name in org vaults, where
// secrets/ sits under <project>/ next to the root machines/, and "" in project
// (.nvolt) vaults, where everything shares one directory.
func coreVault(paths *Paths) vaultops.Vault {
	return vaultops.Vault{
		MachinesDir:    paths.Machines,
		WrappedKeysDir: paths.WrappedKeys,
		SecretsDir:     paths.Secrets,
		Project:        vaultops.ProjectFromPaths(paths.Machines, paths.Secrets),
	}
}

// WrapMasterKeyForMachines wraps the master key for machines with permission prompts
// Uses unified paths - works identically in both local and global modes
// If autoGrant is true, automatically grants access to all machines without prompting
//
// Nothing is written until every selected machine passed the core's
// preflight: sync --rotate re-encrypts secrets before calling this, so a
// partial rewrap would leave machines holding a key that decrypts nothing.
// Machines that must be wrapped (existing access, self, or autoGrant) and are
// refused abort the whole call; machines that would only be granted after a
// prompt are skipped with a notice instead of being asked about.
func WrapMasterKeyForMachines(paths *Paths, environment string, masterKey []byte, grantedBy string, autoGrant bool) error {
	v := coreVault(paths)
	machines, err := v.ListMachines()
	if err != nil {
		return fmt.Errorf("failed to list machines: %w", err)
	}

	if len(machines) == 0 {
		return fmt.Errorf("no machines found in vault")
	}

	needsPrompt := promptNeeded(paths, environment, grantedBy, autoGrant)

	// Preflight the machines that will be wrapped regardless of prompts.
	if err := checkMustWrap(v, machines, needsPrompt); err != nil {
		return err
	}

	var selected []*types.MachineInfo
	for _, machine := range machines {
		// If key doesn't exist and not auto-granting, prompt for permission
		// Skip prompt for the current machine (self)
		if needsPrompt(machine) {
			if err := v.CheckWrappable(machine); err != nil {
				fmt.Printf("⊘ Skipping machine '%s': %v\n", machine.ID, err)
				continue
			}
			fmt.Printf("\nMachine '%s' (%s) does not have access to '%s' environment.\n",
				machine.ID, machine.Hostname, environment)
			fmt.Printf("Grant access? (y/n): ")

			var response string
			fmt.Scanln(&response)

			if response != "y" && response != "yes" {
				fmt.Printf("⊘ Skipping machine '%s'\n", machine.ID)
				continue
			}
			fmt.Printf("✓ Granting access to '%s'\n", machine.ID)
		}
		selected = append(selected, machine)
	}

	return v.WrapAll(selected, environment, masterKey, grantedBy)
}

// PreflightWrapMasterKeyForMachines runs, without writing anything, the
// check WrapMasterKeyForMachines does first: every machine that must be
// wrapped (existing access in environment, grantedBy itself, or all machines
// with autoGrant) passes the core's CheckWrappable (vault policy, pq block,
// public key). Callers that change secrets before wrapping (sync --rotate)
// call it before touching anything.
func PreflightWrapMasterKeyForMachines(paths *Paths, environment, grantedBy string, autoGrant bool) error {
	v := coreVault(paths)
	machines, err := v.ListMachines()
	if err != nil {
		return fmt.Errorf("failed to list machines: %w", err)
	}
	if len(machines) == 0 {
		return fmt.Errorf("no machines found in vault")
	}
	return checkMustWrap(v, machines, promptNeeded(paths, environment, grantedBy, autoGrant))
}

// promptNeeded reports whether wrapping for a machine needs the user's yes:
// it has no access to environment yet, is not grantedBy and autoGrant is off.
func promptNeeded(paths *Paths, environment, grantedBy string, autoGrant bool) func(*types.MachineInfo) bool {
	return func(m *types.MachineInfo) bool {
		return !autoGrant && m.ID != grantedBy && !FileExists(paths.GetWrappedKeyPath(environment, m.ID))
	}
}

// checkMustWrap preflights every machine that needs no prompt to be wrapped.
func checkMustWrap(v vaultops.Vault, machines []*types.MachineInfo, needsPrompt func(*types.MachineInfo) bool) error {
	var must []*types.MachineInfo
	for _, m := range machines {
		if !needsPrompt(m) {
			must = append(must, m)
		}
	}
	return v.CheckAll(must)
}

// WrapMasterKeyForExistingMachines wraps the master key ONLY for machines that already have access
// This is used during push to update existing keys without granting new access
func WrapMasterKeyForExistingMachines(paths *Paths, environment string, masterKey []byte, grantedBy string) error {
	return coreVault(paths).RewrapExisting(environment, masterKey, grantedBy)
}

// GrantMachineAccess grants a specific machine access to an environment
// Returns (wasGranted, error) where wasGranted indicates if access was newly granted
// Returns (false, nil) if machine already has access (not an error)
func GrantMachineAccess(paths *Paths, environment, machineID string, masterKey []byte, grantedBy string) (bool, error) {
	return coreVault(paths).Grant(environment, machineID, masterKey, grantedBy)
}

// CoreVault exposes the shared core's view of paths, for cli commands that
// drive vaultops directly (machine upgrade).
func CoreVault(paths *Paths) vaultops.Vault { return coreVault(paths) }

// ClassicalKeyFromDecrypter adapts an RSA crypto.Decrypter (software key or
// PKCS#11 token) to the core's hybrid.ClassicalKey.
func ClassicalKeyFromDecrypter(dec stdcrypto.Decrypter) hybrid.ClassicalKey { return decrypterKey{dec} }

// decrypterKey adapts a crypto.Decrypter (software *rsa.PrivateKey or a
// PKCS#11-backed decrypter) to the core's classical key: RSA-OAEP-SHA256.
type decrypterKey struct{ dec stdcrypto.Decrypter }

// KeyType is "rsa" only when the decrypter's public key really is RSA (rc2
// item 25 F: it was hard-coded). Anything else reports its Go type, which no
// wrap's classical alg matches, so the core refuses it before any crypto.
func (k decrypterKey) KeyType() string {
	if k.dec == nil {
		return "none"
	}
	switch pub := k.dec.Public().(type) {
	case *rsa.PublicKey:
		if pub != nil {
			return "rsa"
		}
	}
	return fmt.Sprintf("unsupported decrypter key %T", k.dec.Public())
}

func (k decrypterKey) Recover(ct []byte) ([]byte, error) {
	if kt := k.KeyType(); kt != "rsa" {
		return nil, fmt.Errorf("classical key: %s cannot recover an RSA-OAEP share", kt)
	}
	return crypto.UnwrapKey(k.dec, ct)
}

// UnwrapMasterKey unwraps the master key for the current machine in a specific environment
// Uses unified paths - works identically in both local and global modes.
//
// The classical key is supplied by the caller rather than loaded here: this
// package (vault) must NOT import internal/keyprovider, because keyprovider
// already imports vault (LoadPrivateKey, machine info) and doing so would
// create an import cycle. The cli layer owns keyprovider.LoadClassicalKey()
// and passes the resulting hybrid.ClassicalKey (an RSA decrypter adapted with
// ClassicalKeyFromDecrypter: software key or PKCS#11 token; or a P-256 Secure
// Enclave key) down here, so pull/push transparently support hardware keys.
//
// v2 (hybrid) wraps also need the machine's PQ key. Like the decrypter it is
// loaded by the cli (keyprovider.LazyPQKey, same import-cycle reason) and
// passed in; nil is fine for v1 wraps, a v2 wrap then fails with
// vaultops.ErrNoPQKey.
func UnwrapMasterKey(paths *Paths, environment string, ck hybrid.ClassicalKey, pq hybrid.PQKey) ([]byte, error) {
	machineID, err := GetCurrentMachineID()
	if err != nil {
		return nil, fmt.Errorf("failed to get current machine ID: %w", err)
	}
	masterKey, err := coreVault(paths).Unwrap(environment, machineID, ck, pq)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("access denied to '%s' environment: %w\nYou may need to request access from someone with push permissions", environment, err)
	}
	if err != nil {
		if stale := staleWrapError(paths, environment, machineID); stale != nil {
			return nil, stale
		}
		return nil, fmt.Errorf("failed to unwrap master key: %w", err)
	}
	if AfterUnwrap != nil {
		AfterUnwrap()
	}
	return masterKey, nil
}

// AfterUnwrap, set by the CLI, runs after every successful UnwrapMasterKey
// (the first vault decrypt after a TPM token migration deletes the
// pre-migration backup, rc2 item 24 C).
var AfterUnwrap func()

// staleWrapError explains a v2 wrap made for a pq key this machine no longer
// has (its key was rotated, e.g. by the TPM token migration, and this vault
// was not updated): it names the machine and how to get access again. nil
// when that is not the cause.
func staleWrapError(paths *Paths, environment, machineID string) error {
	data, err := os.ReadFile(paths.GetWrappedKeyPath(environment, machineID))
	if err != nil {
		return nil
	}
	_, w2, err := model.ParseWrapped(data)
	if err != nil || w2 == nil || w2.IsClassical() {
		return nil
	}
	mi, err := LoadMachineInfo()
	if err != nil || mi.PQ == nil || mi.PQ.Fingerprint == "" || w2.PQ.PublicKeyFingerprint == mi.PQ.Fingerprint {
		return nil
	}
	return fmt.Errorf("machine %s cannot open the '%s' environment here: its wrap was made for this machine's previous post-quantum key %s, "+
		"and the machine now has key %s (rotated, e.g. by the TPM token migration; this vault was not updated).\n"+
		"Run `pqvolt machine upgrade --republish-pq` in this vault (publishes the new key), then ask a machine with access to run `pqvolt machine grant %s -e %s` (and commit/push)",
		machineID, environment, w2.PQ.PublicKeyFingerprint, mi.PQ.Fingerprint, machineID, environment)
}

// FormatEnvOutput formats secrets as .env format
func FormatEnvOutput(secrets map[string]string) string {
	var builder strings.Builder

	for key, value := range secrets {
		// Quote values that contain spaces or special characters
		if strings.ContainsAny(value, " \t\n\"'\\") {
			value = fmt.Sprintf("\"%s\"", strings.ReplaceAll(value, "\"", "\\\""))
		}
		builder.WriteString(fmt.Sprintf("%s=%s\n", key, value))
	}

	return builder.String()
}

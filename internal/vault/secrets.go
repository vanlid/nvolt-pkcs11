package vault

import (
	"bytes"
	stdcrypto "crypto"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/pkg/core/dotenv"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// ParseEnvFile parses a .env file into a map of key-value pairs (the shared
// parser, pkg/core/dotenv, also used by the apps' .env import).
func ParseEnvFile(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()
	return dotenv.ParseMap(file)
}

// ParseKeyValuePairs parses command-line KEY=VALUE pairs (one pair per -k:
// the value is everything after the first '=', commas included). Keys must
// be .env key names (dotenv.KeyPattern; no path separators). Errors name the
// argument's position or the key, never a value (review rc1 M11).
func ParseKeyValuePairs(pairs []string) (map[string]string, error) {
	envVars := make(map[string]string)

	for i, pair := range pairs {
		key, value, ok := strings.Cut(pair, "=")
		if !ok {
			return nil, fmt.Errorf("-k value number %d is not KEY=VALUE", i+1)
		}
		key = strings.TrimSpace(key) // the value is not trimmed: spaces are kept
		if key == "" {
			return nil, fmt.Errorf("-k value number %d has an empty key", i+1)
		}
		if !dotenv.ValidKey(key) {
			return nil, fmt.Errorf("-k value number %d: %q is not a valid key name (letters, digits, '_', '.', '-'; not starting with a digit, '.' or '-')", i+1, key)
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
	if vaultops.IsSigned(coreVault(paths)) {
		return errors.New("signed vault: use the signed push path")
	}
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
	if err := refuseSigned(paths); err != nil {
		return err
	}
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
			if code, err := vaultops.MachineCode(machine); err == nil {
				fmt.Printf("Machine code: %s (compare with `pqvolt machine show` on that device)\n", code)
			}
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
	if err := refuseSigned(paths); err != nil {
		return err
	}
	return coreVault(paths).RewrapExisting(environment, masterKey, grantedBy)
}

// GrantMachineAccess grants a specific machine access to an environment
// Returns (wasGranted, error) where wasGranted indicates if access was newly granted
// Returns (false, nil) if machine already has access (not an error)
func GrantMachineAccess(paths *Paths, environment, machineID string, masterKey []byte, grantedBy string) (bool, error) {
	if err := refuseSigned(paths); err != nil {
		return false, err
	}
	return coreVault(paths).Grant(environment, machineID, masterKey, grantedBy)
}

// errSignedGrant: the unsigned wrap helpers never write into a signed vault
// (release 1.0.25.3): their wraps and secrets would be unsigned.
var errSignedGrant = errors.New("signed vault: use the signed grant path")

func refuseSigned(paths *Paths) error {
	if vaultops.IsSigned(coreVault(paths)) {
		return errSignedGrant
	}
	return nil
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
	// No wrap for this machine is "access denied"; a missing file further
	// down (e.g. the local sealed pq seed) is not.
	if errors.Is(err, fs.ErrNotExist) && !FileExists(paths.GetWrappedKeyPath(environment, machineID)) {
		return nil, fmt.Errorf("access denied to '%s' environment: %w\nYou may need to request access from someone with push permissions", environment, err)
	}
	if err != nil {
		mk, perr := pqMismatch(paths, environment, machineID, ck)
		if perr != nil {
			return nil, perr
		}
		if mk == nil {
			return nil, fmt.Errorf("failed to unwrap master key: %w", err)
		}
		masterKey = mk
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

// AdoptPublishedPQ, set by the CLI, takes over the pq key the vault
// publishes for this machine (vm, the vault's machines/<id>.json) when it
// differs from this home's key: it must verify the published sealed seed
// with this machine's own sealer before it changes anything (rc2 finding 7).
// It returns the adopted key, or an error saying why it was not adopted
// (nothing changed then).
var AdoptPublishedPQ func(paths *Paths, mi, vm *types.MachineInfo) (hybrid.PQKey, error)

// pqMismatch handles a failed unwrap whose v2 wrap was made for another pq
// key than this home's. When the vault publishes that key for this machine
// (rotated on another computer that shares this machine's identity, e.g.
// the same YubiKey), the key is taken over after verification
// (AdoptPublishedPQ) and the unwrap retried: it returns the master key.
// Otherwise it returns an error that says which side has the newer key and
// what to do; nil, nil when the pq key is not the cause.
func pqMismatch(paths *Paths, environment, machineID string, ck hybrid.ClassicalKey) ([]byte, error) {
	data, err := os.ReadFile(paths.GetWrappedKeyPath(environment, machineID))
	if err != nil {
		return nil, nil
	}
	_, w2, err := model.ParseWrapped(data)
	if err != nil || w2 == nil || w2.IsClassical() {
		return nil, nil
	}
	mi, err := LoadMachineInfo()
	if err != nil || mi.PQ == nil || mi.PQ.Fingerprint == "" || w2.PQ.PublicKeyFingerprint == mi.PQ.Fingerprint {
		return nil, nil
	}
	wrapFP, localFP := w2.PQ.PublicKeyFingerprint, mi.PQ.Fingerprint
	var vaultPQ *types.PQInfo
	vm, verr := LoadMachineInfoFromFile(paths.GetMachineInfoPath(machineID))
	if verr == nil {
		vaultPQ = vm.PQ
	}
	grant := fmt.Sprintf("ask a machine with access to run `pqvolt machine grant %s -e %s` (and commit/push)", machineID, environment)

	switch {
	case mi.PQ.ReplacesKey(wrapFP):
		// This computer's key is the newer one: it was rotated here and
		// this vault (or this wrap) was not updated.
		how := "rotated on this computer with `pqvolt machine upgrade --rotate-pq`"
		if mi.KeySource != nil && mi.KeySource.PQSealer == "tpm" {
			how = "rotated on this computer, e.g. by the TPM token migration or `pqvolt machine upgrade --rotate-pq`"
		}
		if vaultPQ != nil && vaultPQ.Fingerprint == localFP {
			return nil, fmt.Errorf("machine %s cannot open the '%s' environment here: its wrap was made for this machine's older "+
				"post-quantum key %s, which this computer replaced with %s (%s); the vault already lists the new key.\n"+
				"To get access again, %s", machineID, environment, wrapFP, localFP, how, grant)
		}
		return nil, fmt.Errorf("machine %s cannot open the '%s' environment here: its wrap was made for this machine's older "+
			"post-quantum key %s, which this computer replaced with %s (%s; this vault was not updated).\n"+
			"Run `pqvolt machine upgrade --republish-pq` in this vault (publishes the new key), then %s",
			machineID, environment, wrapFP, localFP, how, grant)

	case vaultPQ != nil && vaultPQ.Fingerprint == wrapFP:
		// The vault has another key for this machine than this computer and
		// the wrap is for the vault's key: published from another computer
		// with this machine's identity (same hardware key). Take it over if
		// it verifies here.
		newer := "a different"
		if vaultPQ.ReplacesKey(localFP) {
			newer = "a newer"
		}
		why := "this build cannot take over a published key"
		if vaultPQ.SealedSeed == nil {
			why = "the vault publishes no sealed seed for it, so this computer cannot verify it holds that key"
		} else if !spkiEqual(vm.PublicKey, mi.PublicKey) {
			why = "the vault's machine file has another classical public key than this computer"
		} else if AdoptPublishedPQ != nil {
			key, aerr := AdoptPublishedPQ(paths, mi, vm)
			if aerr == nil {
				mk, uerr := coreVault(paths).Unwrap(environment, machineID, ck, key)
				if uerr != nil {
					return nil, fmt.Errorf("failed to unwrap master key with the post-quantum key taken over from the vault: %w", uerr)
				}
				return mk, nil
			}
			why = aerr.Error()
		}
		sealer := ""
		if vaultPQ.SealedSeed != nil {
			sealer = fmt.Sprintf(" (sealer %s)", vaultPQ.SealedSeed.Sealer)
		}
		return nil, fmt.Errorf("machine %s cannot open the '%s' environment here: the vault has %s post-quantum key %s for this machine, "+
			"published from another computer with the same machine key, and this computer still has %s; "+
			"the vault's key could not be taken over: %s.\n"+
			"With the same security key/token plugged in%s, run the command again (it verifies and takes over the vault's key); "+
			"or run `pqvolt machine upgrade --force` here for a new key of this computer's own (it replaces the key for every computer "+
			"that shares this machine's identity, and the v2 environments must then be granted again: %s)",
			machineID, environment, newer, wrapFP, localFP, why, sealer, grant)

	default:
		vaultSays := "the vault lists no post-quantum key for this machine"
		if vaultPQ != nil {
			vaultSays = fmt.Sprintf("the vault lists key %s", vaultPQ.Fingerprint)
		}
		return nil, fmt.Errorf("machine %s cannot open the '%s' environment here: its wrap was made for post-quantum key %s, "+
			"this computer has %s and %s.\nTo get access again, %s", machineID, environment, wrapFP, localFP, vaultSays, grant)
	}
}

// spkiEqual compares two PEM public keys by their DER.
func spkiEqual(a, b string) bool {
	pa, _ := pem.Decode([]byte(a))
	pb, _ := pem.Decode([]byte(b))
	return pa != nil && pb != nil && bytes.Equal(pa.Bytes, pb.Bytes)
}

// FormatEnvOutput formats secrets as .env format, sorted by key (the shared
// writer, pkg/core/dotenv, also used by the apps' .env export): values
// single-quoted, safe to source; a key that is no .env key name is refused.
func FormatEnvOutput(secrets map[string]string) (string, error) {
	return dotenv.Format(secrets)
}

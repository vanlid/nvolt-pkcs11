// Package mobile is the gomobile-facing API over pkg/core for the Android and
// iOS apps. Only gomobile-safe types cross the boundary: string, bool, int,
// []byte, *Client and the two hardware interfaces below (implemented in
// Kotlin/Swift). Lists cross as JSON strings; errors become exceptions.
//
// The apps clone vault repos into app-private storage (dataDir) with go-git
// and a GitHub fine-grained token (other git hosts: SetHostToken). Unwrapped
// master keys (and, in signed vaults, the device's signing keys opened by the
// same Unlock) live only in the Client's memory and are wiped by Lock. Signed
// vaults (release 1.0.25.3): see signed.go.
package mobile

import (
	"bytes"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// ClassicalKey is the device's hardware classical key (Android StrongBox or
// iOS Secure Enclave P-256; "rsa" is accepted for tests).
type ClassicalKey interface {
	// KeyType is "p256" or "rsa".
	KeyType() string
	// PublicDER returns the PKIX/SPKI DER of the public key.
	PublicDER() ([]byte, error)
	// Recover returns the classical share: ECDH with the 65-byte uncompressed
	// ephemeral point ct (p256) or RSA-OAEP-SHA256 decrypt (rsa). It must
	// return a fresh buffer: the core zeroes it after use.
	Recover(ct []byte) ([]byte, error)
}

// Sealer protects the 64-byte ML-KEM seed on the device. It handles only its
// own payload: the core adds and checks the "NVPQ1"|name header
// (seal.SealSeed/UnsealSeed), so Unseal receives the payload Seal returned,
// never the framed blob. Anything it binds (key alias, machine ID) is fixed
// when it is constructed.
type Sealer interface {
	// Name is the stable sealer name ("strongbox", "keychain", "software").
	Name() string
	Seal(seed []byte) ([]byte, error)
	Unseal(blob []byte) ([]byte, error)
}

// compile-time: the mobile interfaces satisfy the core ones.
var (
	_ hybrid.ClassicalKey = ClassicalKey(nil)
	_ seal.Sealer         = Sealer(nil)
)

// errLocked is returned by operations that need an unlocked environment.
var errLocked = errors.New("environment is locked: unlock it first")

type unlocked struct {
	masterKey []byte
	machineID string // grantedBy for grants made with this key
	// signer is the device's signing key in a signed vault (nil in unsigned
	// vaults, or when the machine has no signing key yet); opened by the same
	// Unlock and wiped with the master key.
	signer *sign.PrivateKey
}

// wipe zeroes the entry's master key and signing key.
func (u *unlocked) wipe() {
	clear(u.masterKey)
	u.signer.Wipe()
}

// Client is the app's handle on its cloned vault repos. Safe for concurrent
// use: repo operations are serialized by mu; the unlocked keys have their own
// lock, so Lock never waits behind a biometric prompt or a network call.
type Client struct {
	// mu serializes repo operations of every Client on the same data
	// directory (review 25.4 C-M3: the apps replace their Client when the
	// token changes while an old call may still run).
	mu      *sync.Mutex
	dataDir string
	token   string // GitHub token: only https://github.com

	credMu    sync.Mutex
	hostCreds map[string]hostCred // other git hosts (NormalizeHost form): SetHostToken

	keysMu sync.Mutex
	epoch  uint64               // bumped by Lock; an Unlock that began before it stores nothing
	keys   map[string]*unlocked // keyed by unlockKey(repoID, project, env)
}

// NewClient returns a client storing clones and its repo list under dataDir
// (app-private storage). githubToken is a GitHub fine-grained token
// (contents: read/write on the vault repos), sent only to https://github.com;
// "" means no authentication. Tokens for other git hosts are added with
// SetHostToken.
func NewClient(dataDir, githubToken string) *Client {
	return &Client{mu: dataDirLock(dataDir), dataDir: dataDir, token: githubToken, keys: map[string]*unlocked{}, hostCreds: map[string]hostCred{}}
}

// dataDirLocks holds one repo lock per data directory (cleaned, absolute).
var dataDirLocks sync.Map

func dataDirLock(dir string) *sync.Mutex {
	k := filepath.Clean(dir)
	if abs, err := filepath.Abs(k); err == nil {
		k = abs
	}
	m, _ := dataDirLocks.LoadOrStore(k, &sync.Mutex{})
	return m.(*sync.Mutex)
}

func unlockKey(repoID, project, env string) string {
	return repoID + "\x00" + project + "\x00" + env
}

// Lock zeroes and forgets every unwrapped master key (the master-key slices
// this Client holds; transient copies inside crypto calls are not tracked).
// An Unlock still running when Lock is called stores nothing.
func (c *Client) Lock() {
	c.keysMu.Lock()
	defer c.keysMu.Unlock()
	c.epoch++
	for k, u := range c.keys {
		u.wipe()
		delete(c.keys, k)
	}
}

func (c *Client) lockEpoch() uint64 {
	c.keysMu.Lock()
	defer c.keysMu.Unlock()
	return c.epoch
}

// storeKey keeps mk and signer (nil in unsigned vaults) unless Lock ran
// since epoch was read (then both are wiped).
func (c *Client) storeKey(epoch uint64, repoID, project, env, machineID string, mk []byte, signer *sign.PrivateKey) error {
	c.keysMu.Lock()
	defer c.keysMu.Unlock()
	if c.epoch != epoch {
		clear(mk)
		signer.Wipe()
		return errors.New("locked while unlocking: unlock again")
	}
	k := unlockKey(repoID, project, env)
	if old, ok := c.keys[k]; ok {
		clear(old.masterKey)
		if old.signer != signer {
			old.signer.Wipe()
		}
	}
	c.keys[k] = &unlocked{masterKey: mk, machineID: machineID, signer: signer}
	return nil
}

func (c *Client) dropRepoKeys(repoID string) {
	c.keysMu.Lock()
	defer c.keysMu.Unlock()
	for k, u := range c.keys {
		if strings.HasPrefix(k, repoID+"\x00") {
			u.wipe()
			delete(c.keys, k)
		}
	}
}

func (c *Client) dropKey(repoID, project, env string) {
	c.keysMu.Lock()
	defer c.keysMu.Unlock()
	k := unlockKey(repoID, project, env)
	if u, ok := c.keys[k]; ok {
		u.wipe()
		delete(c.keys, k)
	}
}

// masterKey returns a copy of env's unlocked key (the caller clears it), so
// a concurrent Lock never zeroes a key while it is in use.
func (c *Client) masterKey(repoID, project, env string) (mk []byte, machineID string, err error) {
	c.keysMu.Lock()
	defer c.keysMu.Unlock()
	u, ok := c.keys[unlockKey(repoID, project, env)]
	if !ok {
		return nil, "", errLocked
	}
	return bytes.Clone(u.masterKey), u.machineID, nil
}

// errSignerMissing: see errSignerMissingText.
var errSignerMissing = errors.New(errSignerMissingText)

// signerFor returns env's unlocked signing key as a vaultops.Signer. The key
// stays owned by the unlocked entry: Lock (and dropKey, dropRepoKeys) wipe
// it, after which a held handle's Sign fails (sign.PrivateKey makes Sign and
// Wipe safe to run concurrently). errLocked when env is not unlocked;
// errSignerMissing when it was unlocked without a signing key.
func (c *Client) signerFor(repoID, project, env string) (vaultops.Signer, error) {
	c.keysMu.Lock()
	defer c.keysMu.Unlock()
	u, ok := c.keys[unlockKey(repoID, project, env)]
	if !ok {
		return vaultops.Signer{}, errLocked
	}
	if u.signer == nil {
		return vaultops.Signer{MachineID: u.machineID}, errSignerMissing
	}
	return vaultops.Signer{MachineID: u.machineID, Key: u.signer}, nil
}

// vector mirrors testdata/vectors/README.md (schema nvolt-vector/1).
type vector struct {
	Schema    string `json:"schema"`
	TestOnly  bool   `json:"test_only"`
	Name      string `json:"name"`
	Classical struct {
		KeyType          string `json:"key_type"`
		PrivateKeyFormat string `json:"private_key_format"`
		PrivateKey       string `json:"private_key"`
	} `json:"classical"`
	PQ struct {
		SeedB64          string `json:"seed_b64"`
		EncapsulationKey string `json:"encapsulation_key_b64"`
	} `json:"pq"`
	Context struct {
		MachineID   string `json:"machine_id"`
		Project     string `json:"project"`
		Environment string `json:"environment"`
	} `json:"context"`
	WrapFile       json.RawMessage `json:"wrap_file"`
	ExpectedMaster string          `json:"expected_master_key"`
}

// RunVectors opens the plan-A golden vectors through the same vault code the
// app uses and returns "ok <n>". vectorsDirOrJSON is a directory of vector
// files, or the JSON of one vector object or an array of them.
func (c *Client) RunVectors(vectorsDirOrJSON string) (string, error) {
	var raws []json.RawMessage
	s := strings.TrimSpace(vectorsDirOrJSON)
	switch {
	case strings.HasPrefix(s, "["):
		if err := json.Unmarshal([]byte(s), &raws); err != nil {
			return "", fmt.Errorf("vectors: %w", err)
		}
	case strings.HasPrefix(s, "{"):
		raws = []json.RawMessage{json.RawMessage(s)}
	default:
		files, err := filepath.Glob(filepath.Join(vectorsDirOrJSON, "*.json"))
		if err != nil {
			return "", err
		}
		sort.Strings(files)
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				return "", err
			}
			raws = append(raws, b)
		}
	}
	if len(raws) == 0 {
		return "", errors.New("vectors: none found")
	}
	if err := os.MkdirAll(c.dataDir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(c.dataDir, ".vectors-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	for i, raw := range raws {
		if err := runVector(filepath.Join(tmp, strconv.Itoa(i)), raw); err != nil {
			return "", fmt.Errorf("vector %d: %w", i, err)
		}
	}
	return "ok " + strconv.Itoa(len(raws)), nil
}

func runVector(dir string, raw []byte) error {
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	if v.Schema != "nvolt-vector/1" || !v.TestOnly {
		return fmt.Errorf("%s: not a test-only nvolt-vector/1", v.Name)
	}
	if err := checkName("environment", v.Context.Environment); err != nil {
		return err
	}
	if err := checkName("machine id", v.Context.MachineID); err != nil {
		return err
	}
	var ck hybrid.ClassicalKey
	switch v.Classical.PrivateKeyFormat {
	case "pem-pkcs1":
		blk, _ := pem.Decode([]byte(v.Classical.PrivateKey))
		if blk == nil {
			return fmt.Errorf("%s: bad PEM", v.Name)
		}
		k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
		if err != nil {
			return err
		}
		ck = hybrid.NewSoftwareRSAKey(k)
	case "p256-scalar-b64":
		b, err := base64.StdEncoding.DecodeString(v.Classical.PrivateKey)
		if err != nil {
			return err
		}
		k, err := ecdh.P256().NewPrivateKey(b)
		if err != nil {
			return err
		}
		ck = hybrid.NewSoftwareP256Key(k)
	case "p384-scalar-b64", "p521-scalar-b64", "x25519-scalar-b64":
		b, err := base64.StdEncoding.DecodeString(v.Classical.PrivateKey)
		if err != nil {
			return err
		}
		ck, err = hybrid.NewSoftwareECKey(v.Classical.KeyType, b)
		if err != nil {
			return fmt.Errorf("%s: %w", v.Name, err)
		}
	default:
		return fmt.Errorf("%s: unknown private_key_format %q", v.Name, v.Classical.PrivateKeyFormat)
	}
	// A classical-only vector (classical-v1 wrap) has no pq key.
	var pq hybrid.PQKey
	if v.PQ.SeedB64 != "" {
		seed, err := base64.StdEncoding.DecodeString(v.PQ.SeedB64)
		if err != nil {
			return err
		}
		var ek []byte
		pq, ek, err = hybrid.NewMLKEMKeyFromSeed(seed)
		if err != nil {
			return err
		}
		if base64.StdEncoding.EncodeToString(ek) != v.PQ.EncapsulationKey {
			return fmt.Errorf("%s: encapsulation key does not match seed", v.Name)
		}
	}
	want, err := base64.StdEncoding.DecodeString(v.ExpectedMaster)
	if err != nil {
		return err
	}
	vt := vaultops.Vault{
		MachinesDir:    filepath.Join(dir, "machines"),
		WrappedKeysDir: filepath.Join(dir, "wrapped_keys"),
		SecretsDir:     filepath.Join(dir, "secrets"),
		Project:        v.Context.Project,
	}
	wp := filepath.Join(vt.WrappedKeysDir, v.Context.Environment, v.Context.MachineID+".json")
	if err := os.MkdirAll(filepath.Dir(wp), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(wp, v.WrapFile, 0o600); err != nil {
		return err
	}
	got, err := vt.Unwrap(v.Context.Environment, v.Context.MachineID, ck, pq)
	if err != nil {
		return fmt.Errorf("%s: %w", v.Name, err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("%s: master key mismatch", v.Name)
	}
	return nil
}

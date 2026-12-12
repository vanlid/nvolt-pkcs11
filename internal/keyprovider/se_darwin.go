//go:build darwin

package keyprovider

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
)

// seHelperName is the Swift Secure Enclave helper (tools/pqvolt-se, built by
// `make pqvolt-se`). seHelperLegacyName is its pre-rc2 name: an installed
// nvolt-se is still found, after pqvolt-se at each location. The helper's
// keys and blobs keep their nvolt names either way.
const (
	seHelperName       = "pqvolt-se"
	seHelperLegacyName = "nvolt-se"
)

// seHelperNames is the lookup order at each location.
var seHelperNames = []string{seHelperName, seHelperLegacyName}

// seHelperEnv overrides the helper location (tests, unusual installs).
// PQVOLT_SE_HELPER is accepted too (applied to this name at CLI startup).
const seHelperEnv = "NVOLT_SE_HELPER"

const seBuildHint = "install.sh installs it next to pqvolt on macOS (reinstall with it), or build it with `make pqvolt-se` and install bin/pqvolt-se next to the pqvolt binary"

// NewSecureEnclaveKey creates a P-256 key-agreement key in the Secure Enclave,
// writes its opaque blob (CryptoKit dataRepresentation, usable only by this
// Mac's Secure Enclave) to blobPath with mode 0600 and returns the key and
// its public key as PKIX DER. blobPath must not exist.
func NewSecureEnclaveKey(blobPath string) (hybrid.ClassicalKey, []byte, error) {
	helper, err := findSEHelper()
	if err != nil {
		return nil, nil, err
	}
	var out struct {
		PublicKeyDERB64 string `json:"public_key_der_b64"`
	}
	if err := runSEHelper(helper, nil, &out, "create", "--out", blobPath); err != nil {
		return nil, nil, err
	}
	der, err := base64.StdEncoding.DecodeString(out.PublicKeyDERB64)
	if err == nil {
		_, err = p256FromDER(der)
	}
	if err != nil {
		os.Remove(blobPath)
		return nil, nil, fmt.Errorf("Secure Enclave helper create returned an unusable public key (%v); rebuild it with `make pqvolt-se`", err)
	}
	if err := os.Chmod(blobPath, seBlobFileMode); err != nil {
		os.Remove(blobPath)
		return nil, nil, err
	}
	return &seKey{helper: helper, blob: blobPath}, der, nil
}

// OpenSecureEnclaveKey returns the Secure Enclave key stored in blobPath.
// The helper is located now, so a missing helper fails before any unwrap.
func OpenSecureEnclaveKey(blobPath string) (hybrid.ClassicalKey, error) {
	helper, err := findSEHelper()
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(blobPath); err != nil {
		return nil, fmt.Errorf("Secure Enclave key blob: %w", err)
	}
	return &seKey{helper: helper, blob: blobPath}, nil
}

type seKey struct{ helper, blob string }

func (*seKey) KeyType() string { return "p256" }

// Recover runs ECDH in the Secure Enclave with the wrap's ephemeral public
// key (65-byte uncompressed point) and returns the 32-byte shared x
// coordinate. Every call returns a fresh buffer.
func (k *seKey) Recover(ct []byte) ([]byte, error) {
	if _, err := ecdh.P256().NewPublicKey(ct); err != nil {
		return nil, fmt.Errorf("p256 classical ct is not a P-256 point: %w", err)
	}
	in, err := json.Marshal(map[string]string{"peer_b64": base64.StdEncoding.EncodeToString(ct)})
	if err != nil {
		return nil, err
	}
	var out struct {
		SharedB64 string `json:"shared_b64"`
	}
	if err := runSEHelper(k.helper, in, &out, "ecdh", "--key", k.blob); err != nil {
		return nil, err
	}
	shared, err := base64.StdEncoding.DecodeString(out.SharedB64)
	if err != nil || len(shared) != 32 {
		return nil, fmt.Errorf("Secure Enclave helper ecdh returned an unusable shared secret; rebuild it with `make pqvolt-se`")
	}
	return shared, nil
}

// findSEHelper locates the helper: $NVOLT_SE_HELPER, then next to the
// pqvolt executable (as invoked and with symlinks resolved), then PATH; at
// each location pqvolt-se first, then the legacy nvolt-se. A missing or
// non-executable helper is an error naming `make pqvolt-se`.
func findSEHelper() (string, error) {
	if p := os.Getenv(seHelperEnv); p != "" {
		return checkSEHelper(p)
	}
	var dirs []string
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
		if r, err := filepath.EvalSymlinks(exe); err == nil && filepath.Dir(r) != filepath.Dir(exe) {
			dirs = append(dirs, filepath.Dir(r))
		}
	}
	for _, d := range dirs {
		for _, name := range seHelperNames {
			p := filepath.Join(d, name)
			if _, err := os.Lstat(p); err == nil {
				return checkSEHelper(p)
			}
		}
	}
	for _, name := range seHelperNames {
		if p, err := exec.LookPath(name); err == nil {
			return p, nil
		}
	}
	// LookPath skips non-executable files; name one if it is there.
	for _, name := range seHelperNames {
		for _, d := range filepath.SplitList(os.Getenv("PATH")) {
			if d == "" {
				continue
			}
			p := filepath.Join(d, name)
			if _, err := os.Stat(p); err == nil {
				return checkSEHelper(p)
			}
		}
	}
	where := "in PATH"
	if len(dirs) > 0 {
		where = fmt.Sprintf("in %s or in PATH", strings.Join(dirs, ", "))
	}
	return "", fmt.Errorf("Secure Enclave helper %s not found (looked %s; the old name %s is accepted too): %s", seHelperName, where, seHelperLegacyName, seBuildHint)
}

func checkSEHelper(p string) (string, error) {
	st, err := os.Stat(p)
	if err != nil {
		return "", fmt.Errorf("Secure Enclave helper %s: %v: %s", p, err, seBuildHint)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("Secure Enclave helper %s is not executable: rebuild it with `make pqvolt-se` (or chmod +x it)", p)
	}
	return p, nil
}

// runSEHelper runs the helper with stdin and decodes its single JSON object
// from stdout into out. Protocol: exit 0 + result object, or exit 1 +
// {"error": "..."}. Anything else is reported as a broken helper with the
// `make pqvolt-se` hint, never as a raw JSON decode error.
func runSEHelper(helper string, stdin []byte, out any, args ...string) error {
	ctx, cancel := helperContext()
	defer cancel()
	cmd := exec.CommandContext(ctx, helper, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	runErr := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return helperTimeoutError("Secure Enclave helper " + filepath.Base(helper))
	}
	var ee *exec.ExitError
	if runErr != nil && !errors.As(runErr, &ee) {
		return fmt.Errorf("cannot run Secure Enclave helper %s: %v: %s", helper, runErr, seBuildHint)
	}
	if runErr != nil {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(so.Bytes(), &e) == nil && e.Error != "" {
			return fmt.Errorf("%s %s: %s", filepath.Base(helper), args[0], e.Error)
		}
		detail := strings.TrimSpace(se.String())
		if detail == "" {
			detail = strings.TrimSpace(so.String())
		}
		return fmt.Errorf("Secure Enclave helper %s %s failed (%v): %s; rebuild it with `make pqvolt-se`", helper, args[0], runErr, detail)
	}
	if err := json.Unmarshal(so.Bytes(), out); err != nil {
		return fmt.Errorf("Secure Enclave helper %s %s returned unexpected output; rebuild it with `make pqvolt-se`", helper, args[0])
	}
	return nil
}

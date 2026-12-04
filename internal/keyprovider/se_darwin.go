//go:build darwin

package keyprovider

import (
	"bytes"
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

// seHelperName is the Swift Secure Enclave helper (tools/nvolt-se, built by
// `make nvolt-se`).
const seHelperName = "nvolt-se"

// seHelperEnv overrides the helper location (tests, unusual installs).
const seHelperEnv = "NVOLT_SE_HELPER"

const seBuildHint = "build it with `make nvolt-se` and install bin/nvolt-se next to the nvolt binary"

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
		return nil, nil, fmt.Errorf("nvolt-se create returned an unusable public key (%v); rebuild it with `make nvolt-se`", err)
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
		return nil, fmt.Errorf("nvolt-se ecdh returned an unusable shared secret; rebuild it with `make nvolt-se`")
	}
	return shared, nil
}

// findSEHelper locates nvolt-se: $NVOLT_SE_HELPER, then next to the nvolt
// executable (as invoked and with symlinks resolved), then PATH. A missing
// or non-executable helper is an error naming `make nvolt-se`.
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
		p := filepath.Join(d, seHelperName)
		if _, err := os.Lstat(p); err == nil {
			return checkSEHelper(p)
		}
	}
	if p, err := exec.LookPath(seHelperName); err == nil {
		return p, nil
	}
	// LookPath skips non-executable files; name one if it is there.
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if d == "" {
			continue
		}
		p := filepath.Join(d, seHelperName)
		if _, err := os.Stat(p); err == nil {
			return checkSEHelper(p)
		}
	}
	where := "in PATH"
	if len(dirs) > 0 {
		where = fmt.Sprintf("in %s or in PATH", strings.Join(dirs, ", "))
	}
	return "", fmt.Errorf("Secure Enclave helper %s not found (looked %s): %s", seHelperName, where, seBuildHint)
}

func checkSEHelper(p string) (string, error) {
	st, err := os.Stat(p)
	if err != nil {
		return "", fmt.Errorf("Secure Enclave helper %s: %v: %s", p, err, seBuildHint)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("Secure Enclave helper %s is not executable: rebuild it with `make nvolt-se` (or chmod +x it)", p)
	}
	return p, nil
}

// runSEHelper runs the helper with stdin and decodes its single JSON object
// from stdout into out. Protocol: exit 0 + result object, or exit 1 +
// {"error": "..."}. Anything else is reported as a broken helper with the
// `make nvolt-se` hint, never as a raw JSON decode error.
func runSEHelper(helper string, stdin []byte, out any, args ...string) error {
	cmd := exec.Command(helper, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	runErr := cmd.Run()
	var ee *exec.ExitError
	if runErr != nil && !errors.As(runErr, &ee) {
		return fmt.Errorf("cannot run Secure Enclave helper %s: %v: %s", helper, runErr, seBuildHint)
	}
	if runErr != nil {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(so.Bytes(), &e) == nil && e.Error != "" {
			return fmt.Errorf("nvolt-se %s: %s", args[0], e.Error)
		}
		detail := strings.TrimSpace(se.String())
		if detail == "" {
			detail = strings.TrimSpace(so.String())
		}
		return fmt.Errorf("Secure Enclave helper %s %s failed (%v): %s; rebuild it with `make nvolt-se`", helper, args[0], runErr, detail)
	}
	if err := json.Unmarshal(so.Bytes(), out); err != nil {
		return fmt.Errorf("Secure Enclave helper %s %s returned unexpected output; rebuild it with `make nvolt-se`", helper, args[0])
	}
	return nil
}

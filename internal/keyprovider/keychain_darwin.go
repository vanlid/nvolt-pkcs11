//go:build darwin

package keyprovider

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

// keychainService is the login-keychain service of the ML-KEM seed items
// (account = machine id, value = hex seed). Only tests change it (to
// "nvolt-pq-test").
var keychainService = "nvolt-pq"

// securityTool is the macOS keychain CLI. The secret only ever reaches it on
// stdin (`security -i`), never in argv.
const securityTool = "/usr/bin/security"

// keychainSealer keeps the 64-byte ML-KEM seed in the user's login keychain.
//
// Sealer contract (payload only): the secret lives in the keychain, so the
// payload stored in ~/.nvolt/pq/<id>.sealed is only a reference to the item:
//
//	{"v":1,"service":"nvolt-pq","account":"<machine id>","seed_sha256":"<b64>"}
//
// Seal adds the item (value = hex seed) and returns that reference; Unseal
// checks the reference names this sealer's service/account, reads the item
// back and checks it against seed_sha256, so a replaced or foreign item is
// reported instead of yielding a wrong key. Seal never overwrites an item
// holding a different seed: that item may be the only copy of a key that
// existing v2 wraps still need.
//
// The login keychain is addressed by explicit path under the real user's
// home directory (os/user, not $HOME), so runs with a temporary HOME still
// use ~/Library/Keychains/login.keychain-db.
type keychainSealer struct {
	service, account string
	keychain         string // path of the login keychain
	security         string // path of the security tool
}

type keychainRef struct {
	V          int    `json:"v"`
	Service    string `json:"service"`
	Account    string `json:"account"`
	SeedSHA256 string `json:"seed_sha256"`
}

var errKeychainNotFound = errors.New("keychain item not found")

// newKeychainSealerFor builds a keychain sealer for service/account in the
// real user's login keychain.
func newKeychainSealerFor(service, account string) (*keychainSealer, error) {
	for name, v := range map[string]string{"service": service, "account": account} {
		if err := checkKeychainField(v); err != nil {
			return nil, fmt.Errorf("keychain %s %q: %w", name, v, err)
		}
	}
	kc, err := loginKeychainPath()
	if err != nil {
		return nil, err
	}
	return &keychainSealer{service: service, account: account, keychain: kc, security: securityTool}, nil
}

// checkKeychainField rejects values that cannot be passed safely inside a
// double-quoted `security -i` argument.
func checkKeychainField(v string) error {
	if v == "" {
		return errors.New("empty")
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' {
			return fmt.Errorf("contains an unsupported character %q", r)
		}
	}
	return nil
}

// loginKeychainPath is <real home>/Library/Keychains/login.keychain-db, the
// home directory taken from the user database (getpwuid), not $HOME.
func loginKeychainPath() (string, error) {
	u, err := user.Current()
	if err != nil {
		return "", fmt.Errorf("cannot look up the current user for the login keychain: %w", err)
	}
	if u.HomeDir == "" {
		return "", errors.New("cannot find the current user's home directory for the login keychain")
	}
	p := filepath.Join(u.HomeDir, "Library", "Keychains", "login.keychain-db")
	if err := checkKeychainField(p); err != nil {
		return "", fmt.Errorf("login keychain path %q: %w", p, err)
	}
	return p, nil
}

func (k *keychainSealer) Name() string { return SealerKeychain }

// Seal stores hex(seed) as the keychain item and returns the reference payload.
func (k *keychainSealer) Seal(seed []byte) ([]byte, error) {
	if len(seed) == 0 {
		return nil, errors.New("keychain seal: empty seed")
	}
	if _, err := os.Stat(k.keychain); err != nil {
		return nil, fmt.Errorf("login keychain not found at %s: %w", k.keychain, err)
	}
	h := hex.EncodeToString(seed)
	// Every value was checked by checkKeychainField (no quote, backslash or
	// control character), so it is safe inside a double-quoted token.
	cmd := fmt.Sprintf("add-generic-password -s \"%s\" -a \"%s\" -j \"%s\" -w \"%s\" \"%s\"\n",
		k.service, k.account, "nvolt ML-KEM-768 seed needed for v2 wraps", h, k.keychain)
	out, code, err := k.run(cmd, "-i")
	if err != nil {
		return nil, err
	}
	created := true
	switch cerr := classifySecurity(code, out); {
	case cerr == nil:
	case errors.Is(cerr, errKeychainDuplicate):
		existing, err := k.read()
		if err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare([]byte(existing), []byte(h)) != 1 {
			return nil, fmt.Errorf("keychain item %s/%s already holds a different seed; refusing to overwrite it (v2 wraps may still need it). Remove it only if you are sure: security delete-generic-password -s %s -a %s %s",
				k.service, k.account, k.service, k.account, k.keychain)
		}
		created = false
	default:
		return nil, k.scrub(cerr, h)
	}
	got, err := k.read()
	if err == nil && subtle.ConstantTimeCompare([]byte(got), []byte(h)) != 1 {
		err = fmt.Errorf("keychain item %s/%s does not read back the stored seed", k.service, k.account)
	}
	if err != nil {
		if created {
			_ = k.Delete()
		}
		return nil, err
	}
	sum := sha256.Sum256(seed)
	return json.Marshal(keychainRef{V: 1, Service: k.service, Account: k.account, SeedSHA256: base64.StdEncoding.EncodeToString(sum[:])})
}

// Unseal reads the seed named by the reference payload from the keychain.
func (k *keychainSealer) Unseal(payload []byte) ([]byte, error) {
	var ref keychainRef
	if err := json.Unmarshal(payload, &ref); err != nil {
		return nil, fmt.Errorf("keychain: bad sealed reference: %w", err)
	}
	if ref.V != 1 {
		return nil, fmt.Errorf("keychain: unsupported sealed reference version %d", ref.V)
	}
	if ref.Service != k.service || ref.Account != k.account {
		return nil, fmt.Errorf("keychain: sealed seed belongs to %s/%s, not %s/%s", ref.Service, ref.Account, k.service, k.account)
	}
	want, err := base64.StdEncoding.DecodeString(ref.SeedSHA256)
	if err != nil || len(want) != sha256.Size {
		return nil, errors.New("keychain: bad seed_sha256 in sealed reference")
	}
	h, err := k.read()
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(h)
	if err != nil {
		return nil, fmt.Errorf("keychain item %s/%s is not a hex seed", k.service, k.account)
	}
	sum := sha256.Sum256(seed)
	if subtle.ConstantTimeCompare(sum[:], want) != 1 {
		clear(seed)
		return nil, fmt.Errorf("keychain item %s/%s holds a different seed than the one sealed for this machine", k.service, k.account)
	}
	return seed, nil
}

// Delete removes the keychain item; a missing item is not an error.
func (k *keychainSealer) Delete() error {
	out, code, err := k.run("", "delete-generic-password", "-s", k.service, "-a", k.account, k.keychain)
	if err != nil {
		return err
	}
	if cerr := classifySecurity(code, out); cerr != nil && !errors.Is(cerr, errKeychainNotFound) {
		return cerr
	}
	return nil
}

// read returns the item's value (hex seed); the password is printed by
// security on stdout, the argv holds only service/account/path.
func (k *keychainSealer) read() (string, error) {
	out, code, err := k.run("", "find-generic-password", "-s", k.service, "-a", k.account, "-w", k.keychain)
	if err != nil {
		return "", err
	}
	if cerr := classifySecurity(code, out); cerr != nil {
		if errors.Is(cerr, errKeychainNotFound) {
			return "", fmt.Errorf("keychain item %s/%s not found in %s: %w", k.service, k.account, k.keychain, errKeychainNotFound)
		}
		return "", cerr
	}
	return strings.TrimSpace(out.stdout), nil
}

type securityOutput struct{ stdout, stderr string }

// run executes the security tool. Exit statuses are returned, not errors;
// err is only set when the tool could not be run at all.
func (k *keychainSealer) run(stdin string, args ...string) (securityOutput, int, error) {
	ctx, cancel := helperContext()
	defer cancel()
	cmd := exec.CommandContext(ctx, k.security, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	out := securityOutput{stdout: o.String(), stderr: e.String()}
	if ctx.Err() == context.DeadlineExceeded {
		return out, -1, helperTimeoutError(k.security)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out, ee.ExitCode(), nil
	}
	if err != nil {
		return out, -1, fmt.Errorf("cannot run %s: %w", k.security, err)
	}
	return out, 0, nil
}

var errKeychainDuplicate = errors.New("keychain item already exists")

// classifySecurity maps a security(1) exit status to an error. The status is
// the low byte of the OSStatus: 36 = -25308 errSecInteractionNotAllowed
// (locked keychain, no UI: ssh), 51 = -25293 errSecAuthFailed (unlock
// refused), 44 = -25300 errSecItemNotFound, 45 = -25299 errSecDuplicateItem.
func classifySecurity(code int, out securityOutput) error {
	if code == 0 {
		return nil
	}
	text := out.stderr + out.stdout
	switch {
	case code == 36 || code == 51 || strings.Contains(text, "-25308") ||
		strings.Contains(text, "User interaction is not allowed") || strings.Contains(text, "errSecInteractionNotAllowed"):
		return ErrKeychainLocked
	case code == 44 || strings.Contains(text, "-25300"):
		return errKeychainNotFound
	case code == 45 || strings.Contains(text, "-25299"):
		return errKeychainDuplicate
	}
	return fmt.Errorf("security failed (exit %d): %s", code, strings.TrimSpace(out.stderr))
}

// scrub removes the hex seed from an error text, in case security ever
// echoes its command line.
func (k *keychainSealer) scrub(err error, secret string) error {
	if err == nil || errors.Is(err, ErrKeychainLocked) || !strings.Contains(err.Error(), secret) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), secret, "<redacted>"))
}

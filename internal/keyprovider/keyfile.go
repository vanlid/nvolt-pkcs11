package keyprovider

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/mattn/go-isatty"

	"github.com/iluxav/nvolt/internal/pinentry"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/sshkey"
	"github.com/iluxav/nvolt/pkg/types"
)

// Key-file machines (rc2 item 20C amended): the classical key is an existing
// private key file, an SSH key, referenced by key_source.path and read on
// every use. pqvolt never copies, moves or rewrites it.

// SSHPassphraseEnv, when set, supplies the passphrase of an encrypted key
// file instead of the terminal prompt. CI only: it is honoured only when
// stdin is not a terminal (at a terminal the user is asked), it is removed
// from the process environment as soon as it is read (with its PQVOLT_
// alias) so no child process inherits it, and `pqvolt run` scrubs it from
// the child's environment too. It is tried once: a wrong value is an error.
const SSHPassphraseEnv = "NVOLT_SSH_KEY_PASSPHRASE"

// sshPassphraseEnvAlias is the PQVOLT_ spelling of SSHPassphraseEnv.
const sshPassphraseEnvAlias = "PQVOLT_SSH_KEY_PASSPHRASE"

// stdinIsTerminal reports whether stdin is a terminal (go-isatty, which also
// recognises Windows consoles and mintty). A variable so tests can choose.
var stdinIsTerminal = func() bool {
	fd := os.Stdin.Fd()
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

// envPassphrase holds SSHPassphraseEnv after it was taken out of the process
// environment, for the rest of the command (memory only).
var envPassphrase struct {
	sync.Mutex
	v string
}

// takeEnvPassphrase returns the CI passphrase from SSHPassphraseEnv (or one
// already taken by this process), or "" when there is none or stdin is a
// terminal. Either way the variable and its alias are unset at once.
func takeEnvPassphrase() string {
	envPassphrase.Lock()
	defer envPassphrase.Unlock()
	v := os.Getenv(sshPassphraseEnvAlias)
	if v == "" {
		v = os.Getenv(SSHPassphraseEnv)
	}
	_ = os.Unsetenv(SSHPassphraseEnv)
	_ = os.Unsetenv(sshPassphraseEnvAlias)
	if v != "" {
		envPassphrase.v = v
	}
	if envPassphrase.v == "" {
		return ""
	}
	if stdinIsTerminal() {
		if v != "" {
			fmt.Fprintf(os.Stderr, "Note: %s is ignored at a terminal (it is for CI); asking instead.\n", SSHPassphraseEnv)
		}
		return ""
	}
	return envPassphrase.v
}

// sshPassphraseAttempts is how many times a wrong passphrase is asked for
// again, like ssh (NumberOfPasswordPrompts 3).
const sshPassphraseAttempts = 3

// sshPassphrasePrompt asks for the passphrase of the key file at path
// (attempt 1..3), hidden. A variable so tests can answer it.
var sshPassphrasePrompt = func(path string, attempt int) ([]byte, error) {
	prompt := fmt.Sprintf("Enter passphrase for %s: ", path)
	if attempt > 1 {
		prompt = fmt.Sprintf("Bad passphrase, try again for %s: ", path)
	}
	pw, err := pinentry.ReadPassphrase(prompt)
	if err != nil {
		return nil, fmt.Errorf("%w (set %s for non-interactive use)", err, SSHPassphraseEnv)
	}
	return pw, nil
}

// keyFileCache keeps parsed key files for the life of the process (memory
// only), keyed by path and content hash, so one command asks for a
// passphrase once however often it loads the key.
var keyFileCache = struct {
	sync.Mutex
	m map[string]*sshkey.Key
}{}

// ResetKeyFileCache forgets the parsed key files and a taken env
// passphrase (tests).
func ResetKeyFileCache() {
	keyFileCache.Lock()
	keyFileCache.m = nil
	keyFileCache.Unlock()
	envPassphrase.Lock()
	envPassphrase.v = ""
	envPassphrase.Unlock()
}

// KeyFileMissingError is returned when a key-file machine's key file is not
// at its recorded path.
type KeyFileMissingError struct{ Path string }

func (e *KeyFileMissingError) Error() string {
	return fmt.Sprintf("this machine's key is the key file %s, which is missing (moved or deleted?); "+
		"put it back, or re-point this machine at its new location: pqvolt rebind --software --privkey <path>", e.Path)
}

// LoadKeyFile reads and parses the private key file at path (OpenSSH or PEM;
// see sshkey.Parse), asking for its passphrase when it is encrypted: from
// SSHPassphraseEnv if set and stdin is not a terminal (CI), else a hidden
// prompt, up to 3 attempts. The file
// is only read.
func LoadKeyFile(path string) (*sshkey.Key, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, &KeyFileMissingError{Path: path}
	}
	if err != nil {
		return nil, fmt.Errorf("read key file %s: %w", path, err)
	}
	defer clear(data)
	sum := sha256.Sum256(data)
	cacheKey := path + "\x00" + string(sum[:])
	keyFileCache.Lock()
	defer keyFileCache.Unlock()
	if k, ok := keyFileCache.m[cacheKey]; ok {
		return k, nil
	}

	var k *sshkey.Key
	if env := takeEnvPassphrase(); env != "" {
		k, err = sshkey.Parse(data, func() ([]byte, error) { return []byte(env), nil })
		if errors.Is(err, sshkey.ErrWrongPassphrase) {
			return nil, fmt.Errorf("%w %s (from %s)", sshkey.ErrWrongPassphrase, path, SSHPassphraseEnv)
		}
	} else {
		for attempt := 1; ; attempt++ {
			k, err = sshkey.Parse(data, func() ([]byte, error) { return sshPassphrasePrompt(path, attempt) })
			if !errors.Is(err, sshkey.ErrWrongPassphrase) {
				break
			}
			if attempt == sshPassphraseAttempts {
				return nil, fmt.Errorf("%w %s (%d attempts)", sshkey.ErrWrongPassphrase, path, sshPassphraseAttempts)
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("key file %s: %w", path, err)
	}
	if keyFileCache.m == nil {
		keyFileCache.m = map[string]*sshkey.Key{}
	}
	keyFileCache.m[cacheKey] = k
	return k, nil
}

// LoadMachineKeyFile loads the key file of a key-file machine and checks that
// it is this machine's key (fingerprint and key type of machine-info.json).
func LoadMachineKeyFile(mi *types.MachineInfo) (*sshkey.Key, error) {
	if mi == nil || mi.KeySource == nil || mi.KeySource.Path == "" {
		return nil, errors.New("this machine has no key file (key_source.path)")
	}
	return LoadMachineKeyFileAt(mi, mi.KeySource.Path)
}

// LoadMachineKeyFileAt loads the key file at p and checks that it is mi's
// key (rebind checks a new location before recording it).
func LoadMachineKeyFileAt(mi *types.MachineInfo, p string) (*sshkey.Key, error) {
	k, err := LoadKeyFile(p)
	if err != nil {
		return nil, err
	}
	if fp := hybrid.Fingerprint(k.SPKI); fp != mi.Fingerprint {
		return nil, fmt.Errorf("the key file %s is not this machine's key (it is %s, machine %s is %s); "+
			"point the machine at the right file: pqvolt rebind --software --privkey <path>", p, fp, mi.ID, mi.Fingerprint)
	}
	if kt := mi.KeyType; kt != k.KeyType && !(kt == "" && k.KeyType == "rsa") {
		return nil, fmt.Errorf("the key file %s is a %s key but machine %s is key_type %q", p, k.KeyType, mi.ID, kt)
	}
	return k, nil
}

// loadThisMachineKeyFile loads the key file of this machine (machine-info.json).
func loadThisMachineKeyFile() (*sshkey.Key, error) {
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		return nil, err
	}
	return LoadMachineKeyFile(mi)
}

// newKeyFileSealer is the software sealer of a key-file machine whose key
// file is at path, keyed from the canonical private key (PKCS#8 DER), not
// the file's bytes (seal.NewSoftwareKeySealer).
func newKeyFileSealer(path string) (seal.Sealer, error) {
	mi, err := vault.LoadMachineInfo()
	if err != nil {
		return nil, err
	}
	k, err := LoadMachineKeyFileAt(mi, path)
	if err != nil {
		return nil, fmt.Errorf("software pq sealer: %w", err)
	}
	der, err := k.PKCS8()
	if err != nil {
		return nil, err
	}
	defer clear(der)
	return seal.NewSoftwareKeySealer(der), nil
}

// SetSSHPassphrasePrompt replaces the passphrase prompt (tests in other
// packages) and returns a func that restores the previous one.
func SetSSHPassphrasePrompt(f func(path string, attempt int) ([]byte, error)) (restore func()) {
	old := sshPassphrasePrompt
	sshPassphrasePrompt = f
	return func() { sshPassphrasePrompt = old }
}

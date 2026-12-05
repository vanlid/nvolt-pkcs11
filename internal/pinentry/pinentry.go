// Package pinentry resolves a PKCS#11 PIN from the configured pin_mode.
//
// It is deliberately a leaf package (stdlib + golang.org/x/term only) so
// both internal/cli (enrollment via init/join --pkcs11 and `pqvolt rebind
// --pkcs11`) and internal/keyprovider (runtime unwrap via resolvePIN) can
// import it without creating an import cycle: internal/cli already imports
// internal/keyprovider, so PIN entry cannot live in internal/cli.
package pinentry

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

// stdinIsTerminal is term.IsTerminal (a test seam).
var stdinIsTerminal = term.IsTerminal

// Read resolves the PKCS#11 PIN for the given pin_mode:
//   - "prompt": print a prompt to stderr and read the PIN from the TTY
//     without echoing it.
//   - "env": read NVOLT_PKCS11_PIN (error if unset/empty).
//   - "none" or "": no PIN is needed (pinpad / protected authentication
//     path); returns "".
func Read(mode string) (string, error) {
	switch mode {
	case "prompt":
		fd := int(os.Stdin.Fd())
		if !stdinIsTerminal(fd) {
			return "", errors.New("a PIN is needed but stdin is not a terminal (set NVOLT_PKCS11_PIN for non-interactive use)")
		}
		fmt.Fprint(os.Stderr, "🔑 Enter PKCS#11 PIN: ")
		pin, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", fmt.Errorf("read PIN: %w", err)
		}
		return string(pin), nil
	case "env":
		pin := os.Getenv("NVOLT_PKCS11_PIN")
		if pin == "" {
			return "", errors.New("pin_mode=env but NVOLT_PKCS11_PIN is not set")
		}
		return pin, nil
	case "none", "":
		return "", nil
	default:
		return "", fmt.Errorf("unknown pin_mode %q", mode)
	}
}

// ReadPassphrase prints prompt to stderr and reads a passphrase from the
// terminal without echoing it (like ssh). It refuses when stdin is not a
// terminal, so a passphrase never comes from a pipe or argv by accident.
// The caller clears the returned slice.
func ReadPassphrase(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("a passphrase is needed but stdin is not a terminal")
	}
	fmt.Fprint(os.Stderr, prompt)
	pw, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	return pw, nil
}

// ReadFIDO2PIN asks for a security key's FIDO2 PIN without echo (the fido2
// sealer through libfido2 on macOS/Linux; on Windows the Windows Security
// dialog asks). It refuses when stdin is not a terminal: there is no
// environment-variable PIN for the FIDO2 key. The caller clears the slice.
func ReadFIDO2PIN() ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("the security key's FIDO2 PIN is needed but stdin is not a terminal")
	}
	fmt.Fprint(os.Stderr, "🔑 Enter the security key's FIDO2 PIN: ")
	pin, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("read FIDO2 PIN: %w", err)
	}
	// An empty PIN would reach the key as "no PIN": a getAssertion with hmac-secret
	// then succeeds without user verification and yields the WithoutUV secret
	// (touch test 2026-12-05, case D). The fido2 sealer must never seal or unseal
	// without the PIN, so an empty answer is refused here, before any device call
	// (and without costing a PIN try).
	if len(pin) == 0 {
		return nil, errors.New("the FIDO2 PIN must not be empty: the fido2 sealer always uses the PIN")
	}
	return pin, nil
}

// StdinIsTerminal reports whether stdin is a terminal (questions are only
// asked there).
func StdinIsTerminal() bool { return stdinIsTerminal(int(os.Stdin.Fd())) }

// Confirm prints prompt to stderr and reads a yes/no answer from the
// terminal; only "y" or "yes" (any case) is yes, anything else (Enter
// included) is no. It refuses when stdin is not a terminal.
func Confirm(prompt string) (bool, error) {
	if !StdinIsTerminal() {
		return false, errors.New("a yes/no answer is needed but stdin is not a terminal")
	}
	fmt.Fprint(os.Stderr, prompt)
	// One byte at a time up to the newline, so nothing after the answer is
	// read away from a later prompt.
	var line []byte
	b := make([]byte, 1)
	for len(line) < 64 {
		n, err := os.Stdin.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				break
			}
			line = append(line, b[0])
		}
		if err != nil {
			break
		}
	}
	switch strings.ToLower(strings.TrimSpace(string(line))) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

// readSecret reads one line without echo (a test seam).
var readSecret = func(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("a new PIN is needed but stdin is not a terminal")
	}
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return b, err
}

// Bounds of a new token PIN (the built-in module accepts 0..32; an empty
// PIN is pin_mode none and not chosen here).
const (
	MinNewPIN = 4
	MaxNewPIN = 32
)

// ReadNewPIN asks for a new PIN twice without echo (rc2 item 24 C). With
// allowEmpty, Enter at the first prompt returns "" (keep the current PIN).
// A mismatch or a PIN outside MinNewPIN..MaxNewPIN asks again, three times
// at most.
func ReadNewPIN(prompt string, allowEmpty bool) (string, error) {
	for try := 0; try < 3; try++ {
		a, err := readSecret(prompt)
		if err != nil {
			return "", fmt.Errorf("read PIN: %w", err)
		}
		if len(a) == 0 && allowEmpty {
			return "", nil
		}
		if len(a) < MinNewPIN || len(a) > MaxNewPIN {
			fmt.Fprintf(os.Stderr, "The PIN must have %d to %d characters.\n", MinNewPIN, MaxNewPIN)
			continue
		}
		b, err := readSecret("Repeat the new PIN: ")
		if err != nil {
			return "", fmt.Errorf("read PIN: %w", err)
		}
		if string(a) == string(b) {
			return string(a), nil
		}
		fmt.Fprintln(os.Stderr, "The two PINs differ; try again.")
	}
	return "", errors.New("no new PIN chosen (3 attempts)")
}

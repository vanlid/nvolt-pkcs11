package pinentry

import (
	"errors"
	"os"
	"testing"
)

func fakeInput(t *testing.T, lines ...string) {
	t.Helper()
	old := readSecret
	t.Cleanup(func() { readSecret = old })
	readSecret = func(string) ([]byte, error) {
		if len(lines) == 0 {
			return nil, errors.New("no more input")
		}
		l := lines[0]
		lines = lines[1:]
		return []byte(l), nil
	}
}

func TestReadNewPIN(t *testing.T) {
	fakeInput(t, "")
	if p, err := ReadNewPIN("x", true); err != nil || p != "" {
		t.Fatalf("Enter keeps: %q %v", p, err)
	}
	fakeInput(t, "12345", "12345")
	if p, err := ReadNewPIN("x", true); err != nil || p != "12345" {
		t.Fatalf("new PIN: %q %v", p, err)
	}
	fakeInput(t, "12345", "54321", "abc", "9876", "9876")
	if p, err := ReadNewPIN("x", false); err != nil || p != "9876" {
		t.Fatalf("mismatch then too short then ok: %q %v", p, err)
	}
	fakeInput(t, "", "", "")
	if _, err := ReadNewPIN("x", false); err == nil {
		t.Fatal("empty without allowEmpty must not be accepted")
	}
}

func TestReadPromptWithoutTerminal(t *testing.T) {
	old := stdinIsTerminal
	t.Cleanup(func() { stdinIsTerminal = old })
	stdinIsTerminal = func(int) bool { return false }
	_, err := Read("prompt")
	if err == nil || err.Error() != "a PIN is needed but stdin is not a terminal (set NVOLT_PKCS11_PIN for non-interactive use)" {
		t.Fatalf("got %v", err)
	}
}

// TestConfirm: only y/yes is yes; Enter (the default) and anything else is
// no; refused when stdin is not a terminal; reads only up to the newline.
func TestConfirm(t *testing.T) {
	old, oldIn := stdinIsTerminal, os.Stdin
	t.Cleanup(func() { stdinIsTerminal, os.Stdin = old, oldIn })
	stdinIsTerminal = func(int) bool { return true }
	for in, want := range map[string]bool{"\n": false, "y\n": true, "YES\n": true, " y \n": true, "n\n": false, "yep\n": false, "": false} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.WriteString(in + "next line\n")
		_ = w.Close()
		os.Stdin = r
		got, err := Confirm("? ")
		if err != nil || got != want {
			t.Fatalf("%q: got %v, %v; want %v", in, got, err, want)
		}
		if in != "" {
			rest := make([]byte, 64)
			n, _ := r.Read(rest)
			if string(rest[:n]) != "next line\n" {
				t.Fatalf("%q: read past the answer, left %q", in, rest[:n])
			}
		}
		_ = r.Close()
	}
	stdinIsTerminal = func(int) bool { return false }
	if _, err := Confirm("? "); err == nil {
		t.Fatal("Confirm asked without a terminal")
	}
}

package keyprovider

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/sshtest"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/keytype"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/sshkey"
	"github.com/iluxav/nvolt/pkg/types"
)

func srcWithSealer(src *types.KeySource, name string) *types.KeySource {
	c := *src
	c.PQSealer = name
	return &c
}

// fakePrompter answers passphrase prompts from a list and records them.
type fakePrompter struct {
	answers []string
	calls   []string
}

func (f *fakePrompter) prompt(path string, attempt int) ([]byte, error) {
	f.calls = append(f.calls, path)
	if len(f.calls) > len(f.answers) {
		return nil, errors.New("unexpected prompt")
	}
	return []byte(f.answers[len(f.calls)-1]), nil
}

func withPrompter(t *testing.T, answers ...string) *fakePrompter {
	t.Helper()
	f := &fakePrompter{answers: answers}
	old := sshPassphrasePrompt
	sshPassphrasePrompt = f.prompt
	t.Setenv(SSHPassphraseEnv, "")
	ResetKeyFileCache()
	t.Cleanup(func() { sshPassphrasePrompt = old; ResetKeyFileCache() })
	return f
}

// keyFileMachine creates a key-file machine identity from a fresh SSH key.
func keyFileMachine(t *testing.T, kind, pass string) (string, *sshkey.Key) {
	t.Helper()
	withTempNvoltConfig(t)
	p, _ := sshtest.Write(t, t.TempDir(), "id_"+kind, kind, pass)
	data, _ := os.ReadFile(p)
	k, err := sshkey.Parse(data, func() ([]byte, error) { return []byte(pass), nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.InitializeMachineFromKeyFile("kf", p, k.KeyType, k.SPKI); err != nil {
		t.Fatal(err)
	}
	return p, k
}

func TestLoadClassicalKeyFromKeyFile(t *testing.T) {
	for _, tc := range []struct{ kind, kt string }{
		{sshtest.RSA2048, keytype.RSA}, {sshtest.P256, keytype.P256}, {sshtest.P384, keytype.P384},
		{sshtest.P521, keytype.P521}, {sshtest.Ed25519, keytype.X25519},
	} {
		for _, pass := range []string{"", "s3cret"} {
			t.Run(tc.kind+"/pass="+pass, func(t *testing.T) {
				p, k := keyFileMachine(t, tc.kind, pass)
				fp := withPrompter(t, pass)
				before := sshtest.Snapshot(t, p)
				ck, closeFn, err := LoadClassicalKey()
				if err != nil {
					t.Fatal(err)
				}
				defer closeFn()
				if ck.KeyType() != tc.kt {
					t.Fatalf("key type %q", ck.KeyType())
				}
				// A wrap to the machine's public key opens with it.
				seed, _ := hybrid.GenerateMLKEMSeed()
				pq, ek, _ := hybrid.NewMLKEMKeyFromSeed(seed)
				mk := make([]byte, 32)
				rand.Read(mk)
				ctx := hybrid.Context{MachineID: "m", Environment: "e"}
				s, err := hybrid.Wrap(hybrid.Recipient{KeyType: k.KeyType, ClassicalPub: k.SPKI, PQPub: ek}, ctx, mk)
				if err != nil {
					t.Fatal(err)
				}
				got, err := hybrid.Unwrap(s, ctx, ck, pq)
				if err != nil || !bytes.Equal(got, mk) {
					t.Fatalf("unwrap: %v", err)
				}
				if want := map[bool]int{true: 1, false: 0}[pass != ""]; len(fp.calls) != want {
					t.Fatalf("%d prompts, want %d", len(fp.calls), want)
				}
				// Cached in memory: a second load in the same process does not prompt.
				if _, _, err := LoadClassicalKey(); err != nil {
					t.Fatal(err)
				}
				if pass != "" && len(fp.calls) != 1 {
					t.Fatalf("second load prompted again (%d prompts)", len(fp.calls))
				}
				sshtest.AssertUntouched(t, p, before)
			})
		}
	}
}

func TestKeyFileWrongPassphraseRetries(t *testing.T) {
	p, _ := keyFileMachine(t, sshtest.P256, "right")
	before := sshtest.Snapshot(t, p)

	fp := withPrompter(t, "no", "nope", "right")
	if _, _, err := LoadClassicalKey(); err != nil {
		t.Fatalf("third attempt should work: %v", err)
	}
	if len(fp.calls) != 3 {
		t.Fatalf("%d prompts", len(fp.calls))
	}

	fp = withPrompter(t, "a", "b", "c", "right")
	_, _, err := LoadClassicalKey()
	if !errors.Is(err, sshkey.ErrWrongPassphrase) || !strings.Contains(err.Error(), p) || !strings.Contains(err.Error(), "3 attempts") {
		t.Fatalf("after 3 wrong: %v", err)
	}
	if len(fp.calls) != 3 {
		t.Fatalf("%d prompts, want exactly 3", len(fp.calls))
	}
	sshtest.AssertUntouched(t, p, before)
}

func TestKeyFilePassphraseEnv(t *testing.T) {
	keyFileMachine(t, sshtest.Ed25519, "envpw")
	fp := withPrompter(t)
	withStdinTerminal(t, false)
	t.Setenv(SSHPassphraseEnv, "envpw")
	if _, _, err := LoadClassicalKey(); err != nil {
		t.Fatal(err)
	}
	ResetKeyFileCache()
	t.Setenv(SSHPassphraseEnv, "wrong")
	if _, _, err := LoadClassicalKey(); !errors.Is(err, sshkey.ErrWrongPassphrase) || !strings.Contains(err.Error(), SSHPassphraseEnv) {
		t.Fatalf("wrong env passphrase: %v", err)
	}
	if len(fp.calls) != 0 {
		t.Fatal("prompted although the env var is set")
	}
}

func withStdinTerminal(t *testing.T, tty bool) {
	t.Helper()
	old := stdinIsTerminal
	stdinIsTerminal = func() bool { return tty }
	t.Cleanup(func() { stdinIsTerminal = old })
}

// The env passphrase is removed from the process environment as soon as it
// is read (so no child process inherits it), yet stays usable for the rest
// of the command (a second key-file load).
func TestKeyFilePassphraseEnvUnsetAfterRead(t *testing.T) {
	keyFileMachine(t, sshtest.Ed25519, "envpw")
	fp := withPrompter(t)
	withStdinTerminal(t, false)
	t.Setenv(SSHPassphraseEnv, "envpw")
	t.Setenv("PQVOLT_SSH_KEY_PASSPHRASE", "envpw")
	if _, _, err := LoadClassicalKey(); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{SSHPassphraseEnv, "PQVOLT_SSH_KEY_PASSPHRASE"} {
		if v, ok := os.LookupEnv(n); ok {
			t.Fatalf("%s still in the environment after use: %q", n, v)
		}
	}
	keyFileCache.Lock()
	keyFileCache.m = nil // parse again, the env value must still be known
	keyFileCache.Unlock()
	if _, _, err := LoadClassicalKey(); err != nil {
		t.Fatalf("second load in the same command: %v", err)
	}
	if len(fp.calls) != 0 {
		t.Fatal("prompted although the env var was set")
	}
}

// At a terminal the env passphrase is ignored (CI only): the user is asked.
func TestKeyFilePassphraseEnvIgnoredAtTerminal(t *testing.T) {
	keyFileMachine(t, sshtest.Ed25519, "rightpw")
	fp := withPrompter(t, "rightpw")
	withStdinTerminal(t, true)
	t.Setenv(SSHPassphraseEnv, "wrongpw")
	if _, _, err := LoadClassicalKey(); err != nil {
		t.Fatalf("at a terminal: %v", err)
	}
	if len(fp.calls) != 1 {
		t.Fatalf("%d prompts, want 1 (env ignored at a terminal)", len(fp.calls))
	}
	if _, ok := os.LookupEnv(SSHPassphraseEnv); ok {
		t.Fatal("ignored env passphrase left in the environment")
	}
}

func TestKeyFileMissingNamesPathAndRebind(t *testing.T) {
	p, _ := keyFileMachine(t, sshtest.Ed25519, "")
	withPrompter(t)
	if err := os.Rename(p, p+".moved"); err != nil {
		t.Fatal(err)
	}
	_, _, err := LoadClassicalKey()
	if err == nil || !strings.Contains(err.Error(), p) || !strings.Contains(err.Error(), "pqvolt rebind --software --privkey") {
		t.Fatalf("missing key file: %v", err)
	}
}

func TestKeyFileOtherKeyRefused(t *testing.T) {
	p, _ := keyFileMachine(t, sshtest.P256, "")
	withPrompter(t)
	other := sshtest.Marshal(t, sshtest.NewKey(t, sshtest.P256), "")
	if err := os.WriteFile(p, other, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := LoadClassicalKey()
	if err == nil || !strings.Contains(err.Error(), "not this machine's key") {
		t.Fatalf("other key: %v", err)
	}
}

func TestLoadDecrypterKeyFile(t *testing.T) {
	keyFileMachine(t, sshtest.RSA2048, "")
	withPrompter(t)
	dec, _, err := LoadDecrypter()
	if err != nil || dec == nil {
		t.Fatalf("rsa key file decrypter: %v", err)
	}
	keyFileMachine(t, sshtest.Ed25519, "")
	if _, _, err := LoadDecrypter(); err == nil || !strings.Contains(err.Error(), "LoadClassicalKey") {
		t.Fatalf("x25519 key file as RSA decrypter: %v", err)
	}
}

// The software sealer of a key-file machine is keyed from the canonical key
// (PKCS#8), not the file bytes: re-encoding the file with a new passphrase
// keeps the sealed seed openable.
func TestSoftwareSealerKeyFileSurvivesReencoding(t *testing.T) {
	for _, kind := range []string{sshtest.RSA2048, sshtest.P384, sshtest.Ed25519} {
		t.Run(kind, func(t *testing.T) {
			withTempNvoltConfig(t)
			key := sshtest.NewKey(t, kind)
			p := filepath.Join(t.TempDir(), "id")
			if err := os.WriteFile(p, sshtest.Marshal(t, key, "one"), 0o600); err != nil {
				t.Fatal(err)
			}
			k, err := sshkey.Parse(sshtest.Marshal(t, key, ""), nil)
			if err != nil {
				t.Fatal(err)
			}
			mi, err := vault.InitializeMachineFromKeyFile("kf", p, k.KeyType, k.SPKI)
			if err != nil {
				t.Fatal(err)
			}
			withPrompter(t, "one", "two")
			s, err := SealerFor(mi.ID, srcWithSealer(mi.KeySource, SealerSoftware))
			if err != nil {
				t.Fatal(err)
			}
			seed := bytes.Repeat([]byte{3}, 64)
			blob, err := seal.SealSeed(s, seed)
			if err != nil {
				t.Fatal(err)
			}
			// Not the PEM-text sealer of the file bytes.
			data, _ := os.ReadFile(p)
			if _, err := seal.UnsealSeed(seal.NewSoftwareSealer(data), blob); err == nil {
				t.Fatal("sealed under the file bytes")
			}
			// Re-encode with another passphrase (what ssh-keygen -p does).
			if err := os.WriteFile(p, sshtest.Marshal(t, key, "two"), 0o600); err != nil {
				t.Fatal(err)
			}
			ResetKeyFileCache()
			s2, err := SealerFor(mi.ID, srcWithSealer(mi.KeySource, SealerSoftware))
			if err != nil {
				t.Fatal(err)
			}
			got, err := seal.UnsealSeed(s2, blob)
			if err != nil || !bytes.Equal(got, seed) {
				t.Fatalf("after re-encoding: %v", err)
			}
		})
	}
}

func TestKeyFileEmptyPassphraseCountsAsWrong(t *testing.T) {
	p, _ := keyFileMachine(t, sshtest.Ed25519, "right")
	before := sshtest.Snapshot(t, p)
	fp := withPrompter(t, "", "", "")
	_, _, err := LoadClassicalKey()
	if !errors.Is(err, sshkey.ErrWrongPassphrase) || !strings.Contains(err.Error(), "3 attempts") {
		t.Fatalf("3 empty answers: %v", err)
	}
	if len(fp.calls) != 3 {
		t.Fatalf("%d prompts, want 3", len(fp.calls))
	}
	sshtest.AssertUntouched(t, p, before)
}

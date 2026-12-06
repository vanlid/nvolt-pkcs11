package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/sshtest"
	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/keytype"
	"github.com/iluxav/nvolt/pkg/core/sshkey"
)

func freshHome(t *testing.T) *vault.HomePaths {
	t.Helper()
	testhome.Set(t, t.TempDir())
	t.Setenv("NVOLT_CONFIG", "")
	t.Setenv("PQVOLT_CONFIG", "")
	t.Setenv(keyprovider.SSHPassphraseEnv, "")
	keyprovider.ResetKeyFileCache()
	t.Cleanup(keyprovider.ResetKeyFileCache)
	hp, err := vault.GetHomePaths()
	if err != nil {
		t.Fatal(err)
	}
	return hp
}

// answerPassphrase makes the hidden prompt return answers in order.
func answerPassphrase(t *testing.T, answers ...string) *int {
	t.Helper()
	n := 0
	restore := keyprovider.SetSSHPassphrasePrompt(func(path string, attempt int) ([]byte, error) {
		n++
		if n > len(answers) {
			return nil, errors.New("unexpected passphrase prompt")
		}
		return []byte(answers[n-1]), nil
	})
	t.Cleanup(restore)
	return &n
}

func TestMachineInitPrivkeyEachType(t *testing.T) {
	for _, tc := range []struct{ kind, kt string }{
		{sshtest.RSA2048, keytype.RSA}, {sshtest.P256, keytype.P256}, {sshtest.P384, keytype.P384},
		{sshtest.P521, keytype.P521}, {sshtest.Ed25519, keytype.X25519},
	} {
		for _, pass := range []string{"", "pw"} {
			t.Run(tc.kind+"/"+pass, func(t *testing.T) {
				hp := freshHome(t)
				p, _ := sshtest.Write(t, t.TempDir(), "id_key", tc.kind, pass)
				before := sshtest.Snapshot(t, p)
				n := answerPassphrase(t, pass)
				out, err := captureStdout(func() error { return runMachineInitWith(machineInitOpts{privkey: p, name: "ssh"}) })
				if err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				if pass != "" && *n != 1 {
					t.Fatalf("%d prompts", *n)
				}
				if !strings.Contains(out, "same key is now used for SSH and the vault") {
					t.Fatalf("missing note:\n%s", out)
				}
				mi, err := vault.LoadMachineInfo()
				if err != nil {
					t.Fatal(err)
				}
				if mi.KeyType != tc.kt || mi.KeySource == nil || mi.KeySource.Path != p {
					t.Fatalf("machine info %+v %+v", mi, mi.KeySource)
				}
				if !vault.IsKeyRefGuard(hp.PrivateKey) {
					t.Fatal("no private_key.pem guard")
				}
				// Nothing under ~/.nvolt holds the private key.
				filepath.Walk(hp.Root, func(path string, info os.FileInfo, err error) error {
					if err == nil && !info.IsDir() {
						b, _ := os.ReadFile(path)
						if strings.Contains(string(b), "PRIVATE KEY-----") {
							t.Errorf("%s holds a private key", path)
						}
					}
					return nil
				})
				sshtest.AssertUntouched(t, p, before)
			})
		}
	}
}

func TestMachineInitPrivkeyRefusals(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ path, frag string }{
		{sshtest.Blob(t, dir, "sk_ed", sshkey.TypeSKEd25519), "fido2 sealer"},
		{sshtest.Blob(t, dir, "sk_ec", sshkey.TypeSKECDSA), "sign-only"},
		{sshtest.Blob(t, dir, "dsa", sshkey.TypeDSA), "DSA"},
	} {
		freshHome(t)
		before := sshtest.Snapshot(t, tc.path)
		_, err := captureStdout(func() error { return runMachineInitWith(machineInitOpts{privkey: tc.path}) })
		if err == nil || !strings.Contains(err.Error(), tc.frag) {
			t.Fatalf("%s: %v", tc.path, err)
		}
		if ok, _ := vault.IsMachineInitialized(); ok {
			t.Fatal("refused key left an identity")
		}
		sshtest.AssertUntouched(t, tc.path, before)
	}
	// Wrong passphrase three times: no identity.
	freshHome(t)
	p, _ := sshtest.Write(t, dir, "enc", sshtest.P256, "right")
	answerPassphrase(t, "a", "b", "c")
	if _, err := captureStdout(func() error { return runMachineInitWith(machineInitOpts{privkey: p}) }); !errors.Is(err, sshkey.ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if ok, _ := vault.IsMachineInitialized(); ok {
		t.Fatal("identity created after a wrong passphrase")
	}
	// Flags that contradict the key.
	freshHome(t)
	q, _ := sshtest.Write(t, dir, "ed", sshtest.Ed25519, "")
	if _, err := captureStdout(func() error {
		return runMachineInitWith(machineInitOpts{privkey: q, keyType: "p256", keyTypeSet: true})
	}); err == nil || !strings.Contains(err.Error(), "follows the key") {
		t.Fatalf("--key-type with --privkey: %v", err)
	}
	if _, err := captureStdout(func() error {
		return runMachineInitWith(machineInitOpts{privkey: q, secureEnclave: true})
	}); err == nil {
		t.Fatal("--secure-enclave with --privkey accepted")
	}
}

// A PEM RSA key keeps the nvolt key flow: installed as private_key.pem (a
// copy), the source file untouched.
func TestMachineInitPrivkeyPEM(t *testing.T) {
	hp := freshHome(t)
	priv, err := nvcrypto.GenerateRSAKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, _ := nvcrypto.EncodePrivateKeyPEM(priv)
	p := filepath.Join(t.TempDir(), "k.pem")
	os.WriteFile(p, pemBytes, 0o600)
	before := sshtest.Snapshot(t, p)
	if out, err := captureStdout(func() error { return runMachineInitWith(machineInitOpts{privkey: p}) }); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mi, _ := vault.LoadMachineInfo()
	if mi.KeySource != nil && mi.KeySource.Path != "" {
		t.Fatal("PEM key referenced by path")
	}
	got, err := vault.LoadPrivateKey()
	if err != nil || got.N.Cmp(priv.N) != 0 {
		t.Fatalf("private_key.pem: %v", err)
	}
	if hp.PrivateKey == p {
		t.Fatal("same path")
	}
	sshtest.AssertUntouched(t, p, before)
}

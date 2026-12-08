//go:build pkcs11 || tpm_static

package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/internal/keyprovider"
	"github.com/iluxav/nvolt/internal/sshtest"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/hybrid"
)

// The seam between SSH import (key_source {software, path}) and the PKCS#11
// EC provider: a P-256 machine whose key is an OpenSSH key file, with a
// software-sealed ML-KEM seed (sealed under the key file), puts the same key
// on a token (pkcs11 import --privkey), rebinds --pkcs11 to it (EC path),
// unwraps through the token, and rebinds --software --privkey back to the
// key file. pq_sealer and the sealed seed stay valid at every step.
func TestRebindSSHKeyFileToPKCS11ECAndBack(t *testing.T) {
	mod := hsmtest.ProvisionBlank(t)
	hp := freshHome(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	dir := t.TempDir()
	sshPath, _ := sshtest.Write(t, dir, "id_ecdsa", sshtest.P256, "")
	before := sshtest.Snapshot(t, sshPath)

	if err := runMachineInitWith(machineInitOpts{keyType: "rsa", name: "sshec", privkey: sshPath}); err != nil {
		t.Fatalf("machine init --privkey: %v", err)
	}
	mi, _ := vault.LoadMachineInfo()
	if mi.KeyType != "p256" || !vault.IsKeyFileRef(mi.KeySource) {
		t.Fatalf("not a p256 key-file machine: %s %+v", mi.KeyType, mi.KeySource)
	}
	seed := sealSoftwareSeed(t)
	spkiBlk, _ := pem.Decode([]byte(mi.PublicKey))

	unwrapOK := func(step string) {
		t.Helper()
		ck, closeFn, err := keyprovider.LoadClassicalKey()
		if err != nil {
			t.Fatalf("%s: LoadClassicalKey: %v", step, err)
		}
		defer func() { _ = closeFn() }()
		mk := make([]byte, hybrid.MasterKeySize)
		_, _ = rand.Read(mk)
		ctx := hybrid.Context{MachineID: mi.ID, Project: "p", Environment: "default"}
		pq, ek, err := hybrid.NewMLKEMKeyFromSeed(currentSeed(t))
		if err != nil {
			t.Fatalf("%s: seed: %v", step, err)
		}
		s, err := hybrid.Wrap(hybrid.Recipient{KeyType: "p256", ClassicalPub: spkiBlk.Bytes, PQPub: ek}, ctx, mk)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := hybrid.Unwrap(s, ctx, ck, pq); err != nil || !bytes.Equal(got, mk) {
			t.Fatalf("%s: hybrid unwrap: %v", step, err)
		}
		if got := currentSeed(t); !bytes.Equal(got, seed) {
			t.Fatalf("%s: seed changed", step)
		}
	}
	unwrapOK("key file")

	// The same key onto the token.
	if out, err := captureStdout(func() error {
		return runPKCS11Import(mod, hsmtest.TokenLabel, "ssh-p256", "0b", sshPath, "env")
	}); err != nil {
		t.Fatalf("import: %v\n%s", err, out)
	}

	// rebind --pkcs11 (EC): key_source pkcs11, path and pq_sealer kept.
	rebindPKCS11, rebindSoftware = true, false
	rebindModule, rebindURI, rebindPinMode = mod, "pkcs11:token="+hsmtest.TokenLabel+";id=%0b;type=private", "env"
	out, err := captureStdout(runRebind)
	rebindPKCS11, rebindModule, rebindURI = false, "", ""
	if err != nil {
		t.Fatalf("rebind --pkcs11: %v\n%s", err, out)
	}
	mi, _ = vault.LoadMachineInfo()
	if mi.KeySource.Source != sourcePKCS11 || mi.KeySource.Path != sshPath || mi.KeySource.PQSealer != keyprovider.SealerSoftware {
		t.Fatalf("after rebind --pkcs11: %+v", mi.KeySource)
	}
	if !vault.IsKeyRefGuard(hp.PrivateKey) {
		t.Fatal("guard removed by rebind --pkcs11")
	}
	keyprovider.ResetKeyFileCache()
	unwrapOK("token")

	// And back to the key file.
	keyprovider.ResetKeyFileCache()
	if out, err := rebindSoftwareTo(sshPath); err != nil {
		t.Fatalf("rebind --software: %v\n%s", err, out)
	}
	mi, _ = vault.LoadMachineInfo()
	if !vault.IsKeyFileRef(mi.KeySource) || mi.KeySource.Path != sshPath || mi.KeySource.PQSealer != keyprovider.SealerSoftware {
		t.Fatalf("after rebind --software: %+v", mi.KeySource)
	}
	if mi.KeySource.Module != "" || strings.Contains(mi.KeySource.URI, "pkcs11:") {
		t.Fatalf("token fields left in a software key source: %+v", mi.KeySource)
	}
	unwrapOK("key file again")
	sshtest.AssertUntouched(t, sshPath, before)
}

//go:build pkcs11 || tpm_static

package cli

import (
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nvcrypto "github.com/iluxav/nvolt/internal/crypto"
	"github.com/iluxav/nvolt/internal/hsmtest"
	"github.com/iluxav/nvolt/internal/pkcs11"
	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/ui"
	"github.com/iluxav/nvolt/internal/vault"
)

// TestPkcs11ListDefaultOmitsKeyLabel drives runPKCS11List (the pkcs11 list
// command's RunE body) against a real SoftHSM fixture token
// (hsmtest.Provision): the default output shows the module heading with its
// path and "RSA-<bits>  id <hex>" per key but not the key label; Verbose adds
// the label. Skipped unless NVOLT_TEST_PKCS11_MODULE is set.
func TestPkcs11ListDefaultOmitsKeyLabel(t *testing.T) {
	mod := hsmtest.Provision(t)

	ui.SetLevel(ui.LevelInfo)
	defer ui.SetLevel(ui.LevelInfo)
	out, err := captureStdout(func() error { return runPKCS11List(mod) })
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Label: "+hsmtest.KeyLabel) {
		t.Fatalf("default (Info) list output leaked the key label:\n%s", out)
	}
	for _, want := range []string{"Module: ", "Path:  " + mod, "Token: " + hsmtest.TokenLabel, "RSA-2048  id "} {
		if !strings.Contains(out, want) {
			t.Fatalf("default output lacks %q:\n%s", want, out)
		}
	}

	ui.SetLevel(ui.LevelVerbose)
	vout, err := captureStdout(func() error { return runPKCS11List(mod) })
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(vout, "Label: "+hsmtest.KeyLabel) {
		t.Fatalf("expected the key label at Verbose level:\n%s", vout)
	}
}

// TestEnrollPKCS11MachineVerboseShowsModuleURIFingerprint proves
// enrollPKCS11Machine's default (Info) output is the concise "now backed by
// the on-card key" success line (plus the always-shown software-key notice
// when applicable), while Fingerprint/Module/URI/OAEP-mode detail only
// appears at Verbose. Skipped unless NVOLT_TEST_PKCS11_MODULE is set.
func TestEnrollPKCS11MachineVerboseShowsModuleURIFingerprint(t *testing.T) {
	mod := hsmtest.Provision(t)
	uri := "pkcs11:token=" + hsmtest.TokenLabel + ";id=%01;type=private"

	// First identity: enroll at the default (Info) level and assert the
	// technical detail (module path, URI) is absent.
	testhome.Set(t, t.TempDir())
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)

	ui.SetLevel(ui.LevelInfo)
	defer ui.SetLevel(ui.LevelInfo)
	out, err := captureStdout(func() error {
		return enrollPKCS11Machine(mod, uri, "env")
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "now backed by the on-card key") {
		t.Fatalf("expected the concise success line at Info level:\n%s", out)
	}
	if strings.Contains(out, mod) {
		t.Fatalf("default (Info) enroll output leaked the module path:\n%s", out)
	}
	if strings.Contains(out, "id=%01") {
		t.Fatalf("default (Info) enroll output leaked the URI:\n%s", out)
	}

	// Second, separate identity (fresh HOME): enroll at Verbose and assert
	// the same detail now appears, with the literal "%01" surviving intact
	// (single-pass ui.Verbose, no corrupted "%!" artifact and no doubled "%%").
	testhome.Set(t, t.TempDir())
	ui.SetLevel(ui.LevelVerbose)
	vout, err := captureStdout(func() error {
		return enrollPKCS11Machine(mod, uri, "env")
	})
	if err != nil {
		t.Fatal(err)
	}
	mi := readMachineInfo(t)
	if !strings.Contains(vout, mod) {
		t.Fatalf("expected the module path at Verbose level:\n%s", vout)
	}
	if !strings.Contains(vout, "id=%01") {
		t.Fatalf("expected the literal URI at Verbose level:\n%s", vout)
	}
	if strings.Contains(vout, "%!") {
		t.Fatalf("verbose output shows a corrupted format-verb artifact (%%!):\n%s", vout)
	}
	if !strings.Contains(vout, mi.Fingerprint) {
		t.Fatalf("expected the fingerprint at Verbose level:\n%s", vout)
	}
}

// TestPKCS11GenerateShowsChosenKeyAndNextStep drives runPKCS11Generate against
// an empty SoftHSM token and proves the default (Info) output tells the user
// exactly which key was created (type, scheme, label + id) and the copy-paste
// next step to adopt it as the machine identity. Skipped unless
// NVOLT_TEST_PKCS11_MODULE is set.
func TestPKCS11GenerateShowsChosenKeyAndNextStep(t *testing.T) {
	mod := hsmtest.ProvisionBlank(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)

	ui.SetLevel(ui.LevelInfo)
	defer ui.SetLevel(ui.LevelInfo)
	out, err := captureStdout(func() error {
		return runPKCS11Generate(mod, hsmtest.TokenLabel, "gen-key", "05", "rsa3072", "env")
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{hsmtest.TokenLabel, "label=gen-key", "id=05", "RSA-3072", "rsa-oaep-sha256", "pqvolt init --pkcs11", "id=%05"} {
		if !strings.Contains(out, want) {
			t.Fatalf("generate output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "default for new keys") {
		t.Fatalf("explicit --key-type reported as the default:\n%s", out)
	}
}

// TestPKCS11GenerateDefaultAndEC: on an empty SoftHSM token the default is
// RSA-2048 (P-256 is the default only where the token is a TPM or PIV card)
// with id 01; --key-type p384 makes an EC P-384 key.
func TestPKCS11GenerateDefaultAndEC(t *testing.T) {
	mod := hsmtest.ProvisionBlank(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	ui.SetLevel(ui.LevelInfo)
	defer ui.SetLevel(ui.LevelInfo)
	out, err := captureStdout(func() error {
		return runPKCS11Generate(mod, hsmtest.TokenLabel, "", "", "", "env")
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"RSA-2048", "id=01", "label=nvolt", "default for new keys", "id=%01"} {
		if !strings.Contains(out, want) {
			t.Fatalf("default generate output lacks %q:\n%s", want, out)
		}
	}

	mod = hsmtest.ProvisionBlank(t)
	out, err = captureStdout(func() error {
		return runPKCS11Generate(mod, hsmtest.TokenLabel, "ec", "", "p384", "env")
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "EC P-384") || !strings.Contains(out, "p384-ecdh") {
		t.Fatalf("p384 generate output:\n%s", out)
	}
}

// TestPKCS11GenerateRefusesNonEmptyToken: a token that already holds a key
// (the fixture's RSA keys) gets nothing new, whatever --id or --key-type.
func TestPKCS11GenerateRefusesNonEmptyToken(t *testing.T) {
	mod := hsmtest.Provision(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	for _, c := range []struct{ id, kt string }{{"", ""}, {"09", "p256"}, {"01", "rsa2048"}} {
		err := runPKCS11Generate(mod, hsmtest.TokenLabel, "x", c.id, c.kt, "env")
		if err == nil || !strings.Contains(err.Error(), "already holds a key") {
			t.Fatalf("id %q type %q: %v", c.id, c.kt, err)
		}
	}
	if err := runPKCS11Generate(mod, hsmtest.TokenLabel, "x", "", "rsa1024", "env"); err == nil {
		t.Fatal("rsa1024 accepted")
	}
}

// TestPKCS11ImportShowsChosenKeyAndNextStep drives runPKCS11Import against a
// real SoftHSM fixture token and proves import now mirrors generate's output:
// the default (Info) success line names the token, the chosen label and id, and
// the copy-paste `nvolt init --pkcs11` next-step. It also pins the %-escaping
// gotcha: a label containing a literal "%" renders literally (single "%"), not as
// a corrupted "%!"-style artifact or a doubled "%%".
func TestPKCS11ImportShowsChosenKeyAndNextStep(t *testing.T) {
	mod := hsmtest.Provision(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	dir := t.TempDir()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := nvcrypto.EncodePrivateKeyPEM(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "k.pem")
	if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	const labelWithPercent = "my%key"

	ui.SetLevel(ui.LevelInfo)
	defer ui.SetLevel(ui.LevelInfo)
	out, err := captureStdout(func() error {
		return runPKCS11Import(mod, hsmtest.TokenLabel, labelWithPercent, "07", keyPath, "env")
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, hsmtest.TokenLabel) {
		t.Fatalf("expected the success line to name the token at Info level:\n%s", out)
	}
	// Generate parity: the chosen label and id are shown at the default level,
	// and the label's literal "%" survives (rendered as a single "%").
	if !strings.Contains(out, "label="+labelWithPercent) {
		t.Fatalf("expected the chosen label %q at Info level:\n%s", labelWithPercent, out)
	}
	if !strings.Contains(out, "id=07") {
		t.Fatalf("expected the chosen id at Info level:\n%s", out)
	}
	if !strings.Contains(out, "pqvolt init --pkcs11") || !strings.Contains(out, "id=%07") {
		t.Fatalf("expected the copy-paste init next-step with id=%%07 at Info level:\n%s", out)
	}
	if strings.Contains(out, "%!") {
		t.Fatalf("output shows a corrupted format-verb artifact (%%!):\n%s", out)
	}
	if strings.Contains(out, "my%%key") {
		t.Fatalf("output doubled the literal %%, got:\n%s", out)
	}
}

// TestPKCS11ImportAutoAssignsNextFreeID proves that, exactly like generate,
// omitting --id makes import auto-pick the lowest unused single-byte CKA_ID and
// default the label to "nvolt". The SoftHSM fixture pre-seeds ids 01 and 02, so
// the first auto-assignment lands on 03. Skipped unless NVOLT_TEST_PKCS11_MODULE
// is set.
func TestPKCS11ImportAutoAssignsNextFreeID(t *testing.T) {
	mod := hsmtest.Provision(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	dir := t.TempDir()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := nvcrypto.EncodePrivateKeyPEM(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "k.pem")
	if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	ui.SetLevel(ui.LevelInfo)
	defer ui.SetLevel(ui.LevelInfo)
	// Empty label and empty id: label defaults to "nvolt", id auto-assigns to the
	// next free single-byte id (01/02 pre-seeded -> 03).
	out, err := captureStdout(func() error {
		return runPKCS11Import(mod, hsmtest.TokenLabel, "", "", keyPath, "env")
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "label=nvolt") {
		t.Fatalf("expected the default label 'nvolt' at Info level:\n%s", out)
	}
	if !strings.Contains(out, "id=03") {
		t.Fatalf("expected auto-assigned id 03 (01/02 pre-seeded) at Info level:\n%s", out)
	}
	if !strings.Contains(out, "id=%03") {
		t.Fatalf("expected the next-step URI to carry id=%%03:\n%s", out)
	}
}

// TestPKCS11ImportRejectsDuplicateExplicitID proves that, like generate, an
// explicit --id colliding with an existing key on the token is rejected (the
// SoftHSM fixture pre-seeds id 01). Skipped unless NVOLT_TEST_PKCS11_MODULE is
// set.
func TestPKCS11ImportRejectsDuplicateExplicitID(t *testing.T) {
	mod := hsmtest.Provision(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	dir := t.TempDir()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := nvcrypto.EncodePrivateKeyPEM(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "k.pem")
	if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	err = runPKCS11Import(mod, hsmtest.TokenLabel, "dup", "01", keyPath, "env")
	if err == nil {
		t.Fatal("expected an error importing a key with an already-used explicit id 01")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected an 'already exists' duplicate-id error, got: %v", err)
	}
}

// TestRebindToHardwareVerboseShowsModuleFingerprint drives runRebind's
// --pkcs11 path end-to-end: a software identity is created, its exact
// keypair is imported onto a SoftHSM token (so the token's public key matches
// the identity), then rebind --pkcs11 is driven against that token. It proves
// the default (Info) output is just the "now backed by hardware" line, while
// Module/Fingerprint detail only appears at Verbose.
func TestRebindToHardwareVerboseShowsModuleFingerprint(t *testing.T) {
	mod := hsmtest.Provision(t)
	testhome.Set(t, t.TempDir())

	if _, err := vault.InitializeMachine(""); err != nil {
		t.Fatalf("InitializeMachine: %v", err)
	}
	homePaths, err := vault.GetHomePaths()
	if err != nil {
		t.Fatal(err)
	}
	privPEM, err := os.ReadFile(homePaths.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "identity.pem")
	if err := os.WriteFile(keyPath, privPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	if err := runPKCS11Import(mod, hsmtest.TokenLabel, "rebind-key", "09", keyPath, "env"); err != nil {
		t.Fatalf("import identity key onto token: %v", err)
	}

	origPKCS11, origSoftware := rebindPKCS11, rebindSoftware
	origModule, origURI, origPinMode, origPrivkey := rebindModule, rebindURI, rebindPinMode, rebindPrivkey
	defer func() {
		rebindPKCS11, rebindSoftware = origPKCS11, origSoftware
		rebindModule, rebindURI, rebindPinMode, rebindPrivkey = origModule, origURI, origPinMode, origPrivkey
	}()

	rebindPKCS11 = true
	rebindSoftware = false
	rebindModule = mod
	rebindURI = "pkcs11:token=" + hsmtest.TokenLabel + ";id=%09;type=private"
	rebindPinMode = "env"
	rebindPrivkey = ""

	ui.SetLevel(ui.LevelInfo)
	defer ui.SetLevel(ui.LevelInfo)
	out, err := captureStdout(runRebind)
	if err != nil {
		t.Fatalf("runRebind: %v\noutput:\n%s", err, out)
	}
	if !strings.Contains(out, "now backed by hardware") {
		t.Fatalf("expected the concise success line at Info level:\n%s", out)
	}
	if strings.Contains(out, mod) {
		t.Fatalf("default (Info) rebind output leaked the module path:\n%s", out)
	}

	ui.SetLevel(ui.LevelVerbose)
	vout, err := captureStdout(runRebind)
	if err != nil {
		t.Fatalf("runRebind (verbose): %v\noutput:\n%s", err, vout)
	}
	if !strings.Contains(vout, mod) {
		t.Fatalf("expected the module path at Verbose level:\n%s", vout)
	}
	if !strings.Contains(vout, "Fingerprint:") {
		t.Fatalf("expected the fingerprint at Verbose level:\n%s", vout)
	}
}

// TestMachineAddExternalSourceVerboseShowsFingerprintSource moved to
// machine_test.go: it exercises runMachineAdd's --pubkey path only (no
// PKCS#11 hardware involved), so it stays covered in the default
// (non-pkcs11) build alongside this file's other tag-gated tests.

// TestPKCS11GenerateRefusesPIVByTokenInfo: a YubiKey behind another module
// path (p11-kit-proxy, a renamed module) is recognised by its token info,
// and generate refuses before touching the token (it stays empty).
func TestPKCS11GenerateRefusesPIVByTokenInfo(t *testing.T) {
	mod := hsmtest.ProvisionBlank(t)
	t.Setenv("NVOLT_PKCS11_PIN", hsmtest.PIN)
	for _, stub := range []pkcs11.TokenIdentity{
		{Label: hsmtest.TokenLabel, Manufacturer: "Yubico (www.yubico.com)", Model: "YubiKey YK5"},
		{Label: hsmtest.TokenLabel, Manufacturer: "piv_II", Model: "PKCS#15 emulated"},
	} {
		old := tokenIdentityOf
		tokenIdentityOf = func(*pkcs11.Module, string) (pkcs11.TokenIdentity, error) { return stub, nil }
		_, err := captureStdout(func() error {
			return runPKCS11Generate(mod, hsmtest.TokenLabel, "", "03", "", "env")
		})
		tokenIdentityOf = old
		if err == nil || !strings.Contains(err.Error(), "does not generate keys on a PIV card") {
			t.Fatalf("token %+v: want a PIV refusal, got %v", stub, err)
		}
	}
	// The token is still empty: a real generate works afterwards.
	if _, err := captureStdout(func() error {
		return runPKCS11Generate(mod, hsmtest.TokenLabel, "", "", "", "env")
	}); err != nil {
		t.Fatalf("generate after the refusals: %v", err)
	}
}

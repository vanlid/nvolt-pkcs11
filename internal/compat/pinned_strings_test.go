// Package compat pins the on-disk, on-token and crypto names that the pqvolt
// rename (rc2 item 14) must NOT change. They are shared with existing vaults,
// sealed seeds, hardware tokens, mobile key stores and upstream nvolt
// colleagues: renaming any of them strands existing data. The product and
// binary are called pqvolt; everything below keeps its nvolt name.
//
// Exported constants are checked directly; unexported ones are checked as
// source-level literals, so a rename of the literal fails here.
package compat

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/testhome"
	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/link"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// repoRoot is the module root (two levels above this file).
func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Join(filepath.Dir(file), "..", "..")
}

func readSource(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

func TestPinnedExportedConstants(t *testing.T) {
	for _, c := range []struct{ name, got, want string }{
		{"vault.NvoltDir (project vault dir)", vault.NvoltDir, ".nvolt"},
		{"vault.HomeNvoltDir (~/.nvolt)", vault.HomeNvoltDir, ".nvolt"},
		{"model.MarkerFileName", model.MarkerFileName, "!requires-nvolt-hybrid.json"},
		{"model.PolicyFileName", model.PolicyFileName, "policy.json"},
		{"seal.Magic (NVPQ1 header)", seal.Magic, "NVPQ1"},
		{"vaultops.PendingFileName", vaultops.PendingFileName, ".rotation-pending.json"},
		{"link.Prefix (QR deep link the apps register)", link.Prefix, "nvolt://add?"},
		{"seal.SealedPath", filepath.ToSlash(seal.SealedPath("/h", "m1")), "/h/.nvolt/pq/m1.sealed"},
	} {
		if c.got != c.want {
			t.Errorf("%s = %q, must stay %q", c.name, c.got, c.want)
		}
	}
}

func TestPinnedHomeDirDefault(t *testing.T) {
	home := t.TempDir()
	testhome.Set(t, home)
	t.Setenv("NVOLT_CONFIG", "")
	t.Setenv("PQVOLT_CONFIG", "")
	hp, err := vault.GetHomePaths()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, ".nvolt"); hp.Root != want {
		t.Errorf("home root = %q, must stay %q", hp.Root, want)
	}
}

// TestPinnedSourceLiterals pins unexported labels: crypto domain separators
// (HKDF info / GCM AAD), key-store names and token labels.
func TestPinnedSourceLiterals(t *testing.T) {
	for _, c := range []struct{ file, literal string }{
		// crypto labels / AAD / HKDF info
		{"pkg/core/hybrid/hybrid.go", `infoPrefix = "nvolt/wrap/v2"`},
		{"pkg/core/seal/software.go", `softwareInfo = "nvolt/seal/software"`},
		{"internal/keyprovider/seal_pkcs11_seam.go", `tpmSealAADPrefix      = "nvolt/seal/tpm|"`},
		{"internal/keyprovider/seal_fido2.go", `fido2InfoPrefix    = "nvolt/seal/fido2|"`},
		{"internal/keyprovider/seal_fido2_windows.go", `"nvolt/fido2/user|"`},
		// FIDO2 relying party
		{"internal/keyprovider/seal_fido2.go", `fido2RPID          = "nvolt.local"`},
		// PKCS#11 sealing-key label
		{"internal/keyprovider/seal_pkcs11_seam.go", `tpmSealKeyLabelPrefix = "nvolt-pq-seal-"`},
		// macOS login-keychain service of the CLI's ML-KEM seed
		{"internal/keyprovider/keychain_darwin.go", `keychainService = "nvolt-pq"`},
		// Secure Enclave key blobs under ~/.nvolt/se/
		{"internal/keyprovider/se.go", `filepath.Join(hp.Root, "se", machineID+".key")`},
		// env vars (PQVOLT_* is only an alias for these)
		{"internal/vault/paths.go", `"NVOLT_CONFIG"`},
		{"internal/pkcs11/resolve_module.go", `"NVOLT_PKCS11_MODULE"`},
		{"internal/pinentry/pinentry.go", `"NVOLT_PKCS11_PIN"`},
		{"internal/keyprovider/se_darwin.go", `"NVOLT_SE_HELPER"`},
		{"internal/cli/mobile_link.go", `"NVOLT_GITHUB_TOKEN"`},
		{"internal/cli/root.go", `"NVOLT_TPM_CAPS"`},
	} {
		if !strings.Contains(readSource(t, c.file), c.literal) {
			t.Errorf("%s no longer contains %s: this name is shared with existing vaults/keys and must not be renamed", c.file, c.literal)
		}
	}
}

// TestPinnedMobileKeyStoreNames pins the app key-store names (Keychain
// accounts, Android keystore aliases). The apps live in mobile/; the literal
// is searched in every source file so a directory rename does not matter.
func TestPinnedMobileKeyStoreNames(t *testing.T) {
	root := filepath.Join(repoRoot(t), "mobile")
	if _, err := os.Stat(root); err != nil {
		t.Skip("no mobile/ sources in this checkout")
	}
	var src strings.Builder
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "build", ".gradle", "DerivedData", ".build":
				return filepath.SkipDir
			}
			return nil
		}
		if ext := filepath.Ext(p); ext == ".swift" || ext == ".kt" {
			if strings.HasSuffix(strings.TrimSuffix(p, ext), "Test") || strings.HasSuffix(strings.TrimSuffix(p, ext), "Tests") {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			src.Write(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	all := src.String()
	for _, lit := range []string{
		`"nvolt-pq-\(machineID)"`, // iOS Keychain account of the ML-KEM seed
		`"nvolt-se-\(machineID)"`, // iOS Secure Enclave key account
		`"nvolt-seal-$machineId"`, // Android StrongBox sealing-key alias
		`"nvolt-ec-device"`,       // Android classical key alias
	} {
		if !strings.Contains(all, lit) {
			t.Errorf("no app source under mobile/ contains %s: app key-store names must not be renamed", lit)
		}
	}
}

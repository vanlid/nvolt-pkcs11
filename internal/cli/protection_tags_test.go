package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"regexp"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/types"
)

// tagsFixture is a local vault with this machine (software, classical), a
// classical software "other" machine and a hybrid TPM machine "tpm-box"
// (pq seed sealed by the TPM).
func tagsFixture(t *testing.T) *upgradeFixture {
	t.Helper()
	f := newLocalUpgradeFixture(t)
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	m := p256Machine(t, "tpm-box", der, "tpm")
	m.KeySource = &types.KeySource{Source: "pkcs11", Module: "embedded", URI: "pkcs11:token=wolfPKCS11;id=%01", PQSealer: "tpm"}
	if err := vault.AddMachineToVault(vault.GetVaultPaths(f.vaultPath, ""), m); err != nil {
		t.Fatal(err)
	}
	return f
}

// firstLineWith returns the first output line containing s ("" if none).
func firstLineWith(out, s string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, s) {
			return l
		}
	}
	return ""
}

var ansiRE = regexp.MustCompile("\x1b\\[[0-9;]*m")

// TestStatusProtectionTags: `status` tags this machine on its Machine line
// (a software machine says [sw] explicitly) and every machine in the
// Registered Machines table.
func TestStatusProtectionTags(t *testing.T) {
	f := tagsFixture(t)
	out, err := captureStdout(runStatus)
	if err != nil {
		t.Fatalf("status: %v\n%s", err, out)
	}
	out = ansiRE.ReplaceAllString(out, "")
	if l := firstLineWith(out, "Machine:"); !strings.Contains(l, f.self.ID+" [sw]") {
		t.Errorf("Machine line %q: want %q", l, f.self.ID+" [sw]")
	}
	if strings.Contains(out, "Protection:") {
		t.Errorf("a software machine has no Protection sentence:\n%s", out)
	}
	_, registered, ok := strings.Cut(out, "Registered Machines")
	if !ok {
		t.Fatalf("no Registered Machines table:\n%s", out)
	}
	if l := firstLineWith(registered, "Machine ID"); !strings.Contains(l, "Protection") {
		t.Errorf("Registered Machines header %q has no Protection column", l)
	}
	for id, want := range map[string]string{f.self.ID: "[sw]", f.other.ID: "[sw]", "tpm-box": "[tpm, pq:tpm]"} {
		var row string
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, id) && (strings.Contains(l, "registered") || strings.Contains(l, "current")) {
				row = l
			}
		}
		if !strings.Contains(row, want) {
			t.Errorf("machine %s row %q: want %q\n%s", id, row, want, out)
		}
	}
}

// TestMachineListAndVaultShowProtectionTags: `machine list` and `vault show`
// print a Protection line with the tags for every machine.
func TestMachineListAndVaultShowProtectionTags(t *testing.T) {
	tagsFixture(t)
	for name, run := range map[string]func() error{"machine list": runMachineList, "vault show": runVaultShow} {
		out, err := captureStdout(run)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		out = ansiRE.ReplaceAllString(out, "")
		var tags []string
		for _, l := range strings.Split(out, "\n") {
			if _, v, ok := strings.Cut(l, "Protection:"); ok {
				tags = append(tags, strings.TrimSpace(v))
			}
		}
		want := 3 // self, other, tpm-box
		if name == "vault show" {
			want = 4 // plus the Current Machine section
		}
		if len(tags) != want {
			t.Fatalf("%s: %d Protection lines %q, want %d\n%s", name, len(tags), tags, want, out)
		}
		joined := strings.Join(tags, " | ")
		if strings.Count(joined, "[sw]") != want-1 || !strings.Contains(joined, "[tpm, pq:tpm]") {
			t.Errorf("%s: tags %q", name, tags)
		}
	}
}

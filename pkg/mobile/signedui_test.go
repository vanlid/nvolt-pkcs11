package mobile

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/link"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// S5 additions for the apps' UI: Show QR with the vault ID, this device's
// own signing fingerprint (vouch comparison), Forget trust.

func TestBuildLinkWithVault(t *testing.T) {
	id := otherVaultID(t)
	got, err := BuildLinkWithVault("https://github.com/org/repo", id, "")
	if err != nil {
		t.Fatal(err)
	}
	want, _ := link.BuildWith("https://github.com/org/repo", id, "")
	if got != want || !strings.Contains(got, "&vault=") {
		t.Fatalf("%q != %q", got, want)
	}
	// no vault ID: exactly BuildLink (the 25.3 link)
	got, err = BuildLinkWithVault("https://github.com/org/repo", "", "tok_1")
	want, _ = BuildLink("https://github.com/org/repo", "tok_1")
	if err != nil || got != want {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := BuildLinkWithVault("https://github.com/org/repo", "sha256:abc", ""); err == nil {
		t.Fatal("invalid vault ID accepted")
	}
	// round trip through the apps' parser
	l, _ := BuildLinkWithVault("https://github.com/org/repo", id, "")
	s, err := ParseLink(l)
	var p map[string]string
	if err != nil || json.Unmarshal([]byte(s), &p) != nil || p["vault_id"] != id {
		t.Fatalf("%s %v", s, err)
	}
}

type ownMachineS5 struct {
	ID             string `json:"id"`
	Code           string `json:"code"`
	InVault        bool   `json:"in_vault"`
	SigningFP      string `json:"signing_fp"`
	VaultSigningFP string `json:"vault_signing_fp"`
}

func getOwnMachine(t *testing.T, c *Client, repo string, pi *identity) ownMachineS5 {
	t.Helper()
	s, err := c.OwnMachine(repo, pi.id, pi.ck, pi.s, pi.blob)
	if err != nil {
		t.Fatal(err)
	}
	var o ownMachineS5
	if err := json.Unmarshal([]byte(s), &o); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestOwnMachineSigningFingerprint(t *testing.T) {
	e := setupSignedOrg(t)
	pi := joinPhone(t, e)
	o := getOwnMachine(t, e.phone, e.phID, pi)
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	gi := getGrantInfo(t, e.lap, e.lapID, pi.id)
	if o.SigningFP == "" || o.SigningFP != gi.SigningFP || o.VaultSigningFP != o.SigningFP {
		t.Fatalf("own %+v, grant info %+v", o, gi)
	}
}

// A signing block planted into the device's machine file (wrapped to its
// public keys) shows up as a difference: the device shows the key of its own
// local seed, the vault's file another one.
func TestOwnMachinePlantedSigningBlock(t *testing.T) {
	e := setupSignedOrg(t)
	pi := joinPhone(t, e)
	before := getOwnMachine(t, e.phone, e.phID, pi)
	// replace the local seed copy with another key's (as if the file in git
	// had been replaced and the device kept its own)
	m := machineStatusOf(t, mustSigned(t, e.phone, e.phID), pi.id).Info
	other, k, err := newSigningFor(m)
	if err != nil {
		t.Fatal(err)
	}
	k.Wipe()
	if err := e.phone.writeLocalSeed(e.phID, pi.id, other.Signing.WrappedSeed); err != nil {
		t.Fatal(err)
	}
	o := getOwnMachine(t, e.phone, e.phID, pi)
	if o.SigningFP == "" || o.SigningFP == o.VaultSigningFP || o.VaultSigningFP != before.SigningFP {
		t.Fatalf("before %+v, after %+v", before, o)
	}
}

func TestOwnMachineUnsignedUnchanged(t *testing.T) {
	e := setupOrg(t, true)
	s, err := e.phone.OwnMachine(e.phID, e.phoneI.id, e.phoneI.ck, e.phoneI.s, e.phoneI.blob)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s, "signing") {
		t.Fatalf("unsigned OwnMachine has signing fields: %s", s)
	}
}

func mustSigned(t *testing.T, c *Client, repo string) *vaultops.Signed {
	t.Helper()
	sr, err := c.signedFor(repo, "")
	if err != nil || sr == nil {
		t.Fatal(err)
	}
	return sr.sv
}

func TestForgetTrust(t *testing.T) {
	e := setupSignedOrg(t)
	if !getVaultStatus(t, e.phone, e.phID).Pinned {
		t.Fatal("not pinned")
	}
	if err := e.phone.ForgetTrust(e.phID); err != nil {
		t.Fatal(err)
	}
	if getVaultStatus(t, e.phone, e.phID).Pinned {
		t.Fatal("still pinned")
	}
	_, err := e.phone.ListProjects(e.phID)
	checkConfirmFirst(t, err)
	// trusting again works
	if err := e.phone.TrustVault(e.phID, e.vaultID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.phone.ListProjects(e.phID); err != nil {
		t.Fatal(err)
	}
	// nothing pinned: no error
	if err := e.phone.ForgetTrust(e.phID); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.ForgetTrust(e.phID); err != nil {
		t.Fatal(err)
	}
}

// A vault re-created at the same remote is refused while pinned; after
// ForgetTrust the device shows the new ID (VaultStatus) and asks again.
func TestForgetTrustRecreatedVault(t *testing.T) {
	e := setupSignedOrg(t)
	_, lm, key := signedLaptop(t)
	var newID string
	remoteCommit(t, e.url, "re-create", func(d string) {
		for _, p := range []string{"machines", "members", "demo", "!requires-pqvolt-signed.json"} {
			os.RemoveAll(d + "/" + p)
		}
		newID, _ = seedSignedVault(t, d, layoutOrg, lm, key)
	})
	err := e.phone.Sync(e.phID)
	if !errors.Is(err, vaultops.ErrVaultIDMismatch) {
		t.Fatalf("sync of a re-created vault: %v", err)
	}
	if err := e.phone.ForgetTrust(e.phID); err != nil {
		t.Fatal(err)
	}
	vs := getVaultStatus(t, e.phone, e.phID)
	if vs.Pinned || vs.VaultID != newID {
		t.Fatalf("%+v", vs)
	}
	if err := e.phone.TrustVault(e.phID, newID, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
}

func TestForgetTrustUnsigned(t *testing.T) {
	e := setupOrg(t, false)
	if err := e.phone.ForgetTrust(e.phID); err != nil {
		t.Fatal(err)
	}
}

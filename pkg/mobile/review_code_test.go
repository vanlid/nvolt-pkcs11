package mobile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// Review 25.4 A2/D-M2/D-M3/C-M2: in a signed vault the device's own code is
// the v2 code over its own signing key; the vault's code of its record is
// the same only when the record publishes that key.

type ownV2 struct {
	Code      string `json:"code"`
	VaultCode string `json:"vault_code"`
	Signing   string `json:"signing"`
	Warning   string `json:"warning"`
	SigningFP string `json:"signing_fp"`
}

func getOwnV2(t *testing.T, c *Client, repo string, pi *identity) ownV2 {
	t.Helper()
	s, err := c.OwnMachine(repo, pi.id, pi.ck, pi.s, pi.blob)
	if err != nil {
		t.Fatal(err)
	}
	var o ownV2
	if err := json.Unmarshal([]byte(s), &o); err != nil {
		t.Fatal(err)
	}
	return o
}

// plantSigningBlock replaces id's machine file in the remote with one that
// keeps its keys but carries another signing key (git write access only).
func plantSigningBlock(t *testing.T, e *signedEnv, id string) *sign.PrivateKey {
	t.Helper()
	m := machineStatusOf(t, mustSigned(t, e.phone, e.phID), id).Info
	other, k, err := newSigningFor(m)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := members.MarshalMachine(other)
	data, err := members.SignMachineFile(raw, id, k, e.vaultID)
	if err != nil {
		t.Fatal(err)
	}
	remoteCommit(t, e.url, "plant", func(d string) {
		v, _ := signedCoreVault(d, e.layout)
		os.WriteFile(filepath.Join(v.MachinesDir, id+".json"), data, 0o644)
	})
	return k
}

func TestOwnMachineV2Code(t *testing.T) {
	e := setupSignedOrg(t)
	pi := joinPhone(t, e)
	o := getOwnV2(t, e.phone, e.phID, pi)
	if o.Signing != "ok" || o.Warning != "" || o.Code != o.VaultCode {
		t.Fatalf("own %+v", o)
	}
	m := machineStatusOf(t, mustSigned(t, e.phone, e.phID), pi.id).Info
	v1, _ := vaultops.MachineCode(m)
	v2, _ := vaultops.MachineCodeV2(m)
	if o.Code != v2 || o.Code == v1 {
		t.Fatalf("own code %s, v2 %s, v1 %s", o.Code, v2, v1)
	}
	// The member's listings and GrantInfo show the same code.
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	if g := getGrantInfo(t, e.lap, e.lapID, pi.id); g.Code != o.Code {
		t.Fatalf("grant info code %s, device %s", g.Code, o.Code)
	}
	list, err := e.lap.ListMachines(e.lapID)
	if err != nil || codeOf(t, list, pi.id) != o.Code {
		t.Fatalf("list %s %v", list, err)
	}
	// A planted signing block: the device warns, the codes differ, and the
	// member's vouch with the device's code is refused.
	plantSigningBlock(t, e, pi.id)
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	p := getOwnV2(t, e.phone, e.phID, pi)
	if p.Signing != "mismatch" || p.Warning == "" || p.Code != o.Code || p.VaultCode == p.Code {
		t.Fatalf("planted %+v", p)
	}
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Unlock(e.lapID, e.project, "default", e.lapI.id, e.lapI.ck, e.lapI.s, e.lapI.blob); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.GrantSigned(e.lapID, e.project, "default", pi.id, true, o.Code); !errors.Is(err, vaultops.ErrApproval) {
		t.Fatalf("vouch of a planted key: %v", err)
	}
}

// D-M3: the device has no local signing key while the vault publishes one.
func TestOwnMachineNoLocalSeedWarns(t *testing.T) {
	e := setupSignedOrg(t)
	pi := joinPhone(t, e)
	if err := os.Remove(e.phone.sigPath(e.phID, pi.id)); err != nil {
		t.Fatal(err)
	}
	o := getOwnV2(t, e.phone, e.phID, pi)
	if o.Signing != "none" || o.Warning == "" || o.SigningFP != "" || o.Code == o.VaultCode {
		t.Fatalf("own %+v", o)
	}
	if err := os.WriteFile(e.phone.sigPath(e.phID, pi.id), []byte(`{"scheme":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if o := getOwnV2(t, e.phone, e.phID, pi); o.Signing != "unreadable" || o.Warning == "" {
		t.Fatalf("own %+v", o)
	}
}

// C-M2: the user confirmed GrantInfo's code; a sync then brings a replaced
// machine file: GrantSigned and Vouch refuse it at the time of the write.
func TestGrantSignedChecksCodeAfterSync(t *testing.T) {
	e, _ := signedPhone(t, layoutOrg)
	addMachineFile(t, e, "newbie")
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	g := getGrantInfo(t, e.phone, e.phID, "newbie")
	addMachineFile(t, e, "newbie") // replaced in git after the confirmation
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.GrantSigned(e.phID, "demo", "default", "newbie", true, g.Code); !errors.Is(err, vaultops.ErrApproval) {
		t.Fatalf("grant after the file changed: %v", err)
	}
	if err := e.phone.Vouch(e.phID, "newbie", g.Code); !errors.Is(err, vaultops.ErrApproval) {
		t.Fatalf("vouch after the file changed: %v", err)
	}
	if st := mustSigned(t, e.phone, e.phID).State.StatusOf("newbie"); st == members.StatusMember {
		t.Fatal("vouched")
	}
	g2 := getGrantInfo(t, e.phone, e.phID, "newbie")
	if g2.Code == g.Code {
		t.Fatal("code did not change with the file")
	}
	if err := e.phone.Vouch(e.phID, "newbie", g2.Code); err != nil {
		t.Fatal(err)
	}
}

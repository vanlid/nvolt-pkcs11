package mobile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// laptopView opens a fresh clone of the remote as the laptop would (its own
// trust store, pinned).
func laptopView(t *testing.T, e *signedEnv) (*vaultops.Signed, string) {
	t.Helper()
	d := fresh(t, e.url)
	v, _ := signedCoreVault(d, e.layout)
	tr := trust.New("laptop")
	if err := tr.Pin(e.vaultID); err != nil {
		t.Fatal(err)
	}
	sv, err := vaultops.OpenSigned(v, tr)
	if err != nil {
		t.Fatal(err)
	}
	return sv, d
}

func (e *signedEnv) lapSigner() vaultops.Signer {
	return vaultops.Signer{MachineID: e.lapM.ID, Key: e.lapKey}
}

// joinPhone joins the phone to the signed vault.
func joinPhone(t *testing.T, e *signedEnv) *identity {
	t.Helper()
	pi := &identity{id: "wvanl-pixel-abcdef12", ck: newP256(t), s: softSealer(t)}
	var err error
	if pi.blob, err = e.phone.Join(e.phID, pi.id, "Pixel", pi.ck, pi.s); err != nil {
		t.Fatal(err)
	}
	return pi
}

func machineStatusOf(t *testing.T, sv *vaultops.Signed, id string) vaultops.MachineStatus {
	t.Helper()
	ms, err := sv.Machines()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.Info.ID == id {
			return m
		}
	}
	t.Fatalf("machine %s not listed", id)
	return vaultops.MachineStatus{}
}

func TestJoinSignedSelfSigned(t *testing.T) {
	for _, layout := range []string{layoutOrg, layoutNested} {
		e := setupSigned(t, layout)
		pi := joinPhone(t, e)
		sv, _ := laptopView(t, e)
		ms := machineStatusOf(t, sv, pi.id)
		if ms.Problem != "" || ms.Status != members.StatusUnknown || ms.Info.Signing == nil || ms.Info.PQ == nil || ms.Info.KeyType != "p256" {
			t.Fatalf("%s: phone %+v", layout, ms)
		}
		local, err := e.phone.readLocalSeed(e.phID, pi.id)
		if err != nil || local == nil || *local != *ms.Info.Signing.WrappedSeed {
			t.Fatalf("%s: local seed %v %v", layout, local, err)
		}
		// the laptop's first grant vouches for it
		ws, vouched, err := sv.Grant("default", pi.id, e.mk, e.lapSigner(), ownCode(t, e.phone, e.phID, pi))
		if err != nil || !vouched || len(ws) != 2 {
			t.Fatalf("%s: grant %v %v %d", layout, err, vouched, len(ws))
		}
	}
}

func TestJoinSignedNeedsPin(t *testing.T) {
	e := setupSignedOrg(t)
	c := NewClient(t.TempDir(), "")
	id, err := c.AddRepo(e.url)
	if err != nil {
		t.Fatal(err)
	}
	pi := &identity{id: "m-phone-1234567", ck: newP256(t), s: softSealer(t)}
	_, err = c.Join(id, pi.id, "Pixel", pi.ck, pi.s)
	checkConfirmFirst(t, err)
	if _, err := os.Stat(filepath.Join(fresh(t, e.url), "machines", pi.id+".json")); !os.IsNotExist(err) {
		t.Fatalf("machine file pushed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(c.repoDir(id), "machines", pi.id+".json")); !os.IsNotExist(err) {
		t.Fatalf("machine file written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(c.dataDir, "sig")); !os.IsNotExist(err) {
		t.Fatalf("sig dir: %v", err)
	}
}

func TestJoinSignedHalfJoinRecovery(t *testing.T) {
	e := setupSignedOrg(t)
	pi := joinPhone(t, e)
	sv, _ := laptopView(t, e)
	first := machineStatusOf(t, sv, pi.id).Info
	// blob lost: join again with the same key
	blob, err := e.phone.Join(e.phID, pi.id, "Pixel", pi.ck, pi.s)
	if err != nil {
		t.Fatal(err)
	}
	sv, _ = laptopView(t, e)
	second := machineStatusOf(t, sv, pi.id)
	if second.Problem != "" || second.Info.PQ.PublicKey == first.PQ.PublicKey ||
		second.Info.Signing.Fingerprint == first.Signing.Fingerprint {
		t.Fatalf("rejoin did not replace both blocks: %+v", second)
	}
	if local, _ := e.phone.readLocalSeed(e.phID, pi.id); local == nil || *local != *second.Info.Signing.WrappedSeed {
		t.Fatal("local seed not replaced")
	}
	pi.blob = blob
	// another key under the same ID is refused
	if _, err := e.phone.Join(e.phID, pi.id, "Pixel", newP256(t), pi.s); err == nil {
		t.Fatal("join with another key")
	}
	// once vouched (a member), a rejoin is refused even without a wrap
	sv, d := laptopView(t, e)
	w, err := sv.PrepareVouch(pi.id, e.lapSigner(), vouchCode(t, sv, pi.id))
	if err != nil {
		t.Fatal(err)
	}
	remoteCommit(t, e.url, "vouch", func(dir string) {
		rel, _ := filepath.Rel(d, w.Path)
		p := filepath.Join(dir, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, w.Data, 0o644)
	})
	if _, err := e.phone.Join(e.phID, pi.id, "Pixel", pi.ck, pi.s); err == nil {
		t.Fatal("rejoin of a member")
	}
}

func TestJoinUnsignedUnchanged(t *testing.T) {
	e := setupOrg(t, false)
	b, err := os.ReadFile(filepath.Join(fresh(t, e.url), "machines", e.phoneI.id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var m types.MachineInfo
	if err := json.Unmarshal(b, &m); err != nil || m.Signing != nil {
		t.Fatalf("unsigned join wrote a signing block: %s", b)
	}
	for _, d := range []string{"sig", "trust"} {
		if _, err := os.Stat(filepath.Join(e.phone.dataDir, d)); !os.IsNotExist(err) {
			t.Fatalf("%s dir for an unsigned vault: %v", d, err)
		}
	}
}

package mobile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

// cleanClone fails when the clone has local changes.
func cleanClone(t *testing.T, c *Client, id string) {
	t.Helper()
	if n, err := c.localUnpushed(id); err != nil || n != 0 {
		t.Fatalf("local changes: %d %v", n, err)
	}
}

func TestPutSigned(t *testing.T) {
	for _, layout := range []string{layoutOrg, layoutNested} {
		e, _ := signedPhone(t, layout)
		if err := e.phone.Put(e.phID, e.project, "default", "NEW_KEY", "from phone"); err != nil {
			t.Fatal(err)
		}
		if err := e.phone.Push(e.phID, "phone edit"); err != nil {
			t.Fatal(err)
		}
		sv, _ := laptopView(t, e)
		if v, err := sv.RevealSecret("default", "NEW_KEY", e.mk); err != nil || v != "from phone" {
			t.Fatalf("%s: laptop reveal %q %v", layout, v, err)
		}
		if ps, err := sv.VerifyAll(); err != nil || len(ps) != 0 {
			t.Fatalf("%s: verify all %v %v", layout, ps, err)
		}
		if v, err := e.phone.Reveal(e.phID, e.project, "default", "NEW_KEY"); err != nil || v != "from phone" {
			t.Fatalf("%s: phone reveal %q %v", layout, v, err)
		}
	}
}

func TestPutSignedOneUnseal(t *testing.T) {
	e := setupSignedOrg(t)
	pi := joinPhone(t, e)
	grantPhone(t, e, pi)
	var unseals atomic.Int32
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, countingSealer{pi.s, &unseals}, pi.blob); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"A", "B", "C"} {
		if err := e.phone.Put(e.phID, "demo", "default", k, "v"+k); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.phone.Push(e.phID, "three"); err != nil {
		t.Fatal(err)
	}
	if unseals.Load() != 1 {
		t.Fatalf("unseals %d", unseals.Load())
	}
	e.phone.Lock()
	if err := e.phone.Put(e.phID, "demo", "default", "D", "v"); !errors.Is(err, errLocked) {
		t.Fatalf("put after lock: %v", err)
	}
}

func TestGrantRefusesVouch(t *testing.T) {
	e, _ := signedPhone(t, layoutOrg)
	addMachineFile(t, e, "newbie")
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	err := e.phone.Grant(e.phID, "demo", "default", "newbie")
	if err == nil || !errors.Is(err, vaultops.ErrUnverified) || !strings.Contains(err.Error(), "signed vault: machine newbie is not a member") {
		t.Fatalf("grant of a non-member: %v", err)
	}
	if err := e.phone.GrantSigned(e.phID, "demo", "default", "newbie", false, ""); err == nil {
		t.Fatal("GrantSigned without vouch granted a non-member")
	}
	cleanClone(t, e.phone, e.phID)
}

type grantInfo struct {
	ID          string `json:"id"`
	Hostname    string `json:"hostname"`
	Status      string `json:"status"`
	NeedsVouch  bool   `json:"needs_vouch"`
	Readmit     bool   `json:"readmit"`
	SigningFP   string `json:"signing_fp"`
	PublicKeyFP string `json:"public_key_fp"`
	PQFP        string `json:"pq_fp"`
	Code        string `json:"code"`
}

func getGrantInfo(t *testing.T, c *Client, repo, id string) grantInfo {
	t.Helper()
	s, err := c.GrantInfo(repo, id)
	if err != nil {
		t.Fatal(err)
	}
	var g grantInfo
	if err := json.Unmarshal([]byte(s), &g); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestGrantSignedVouches(t *testing.T) {
	e, _ := signedPhone(t, layoutOrg)
	k := addMachineFile(t, e, "newbie")
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	g := getGrantInfo(t, e.phone, e.phID, "newbie")
	if g.Status != statusNotMember || !g.NeedsVouch || g.Readmit || g.SigningFP != k.Public().Fingerprint() || g.PublicKeyFP == "" || g.PQFP == "" {
		t.Fatalf("grant info %+v", g)
	}
	if g := getGrantInfo(t, e.phone, e.phID, "laptop"); g.Status != statusMember || g.NeedsVouch {
		t.Fatalf("laptop %+v", g)
	}
	// Review 25.4 A2/C-M2: the vouch needs the confirmed code of the file.
	if err := e.phone.GrantSigned(e.phID, "demo", "default", "newbie", true, ""); !errors.Is(err, vaultops.ErrApproval) {
		t.Fatalf("vouch without the confirmed code: %v", err)
	}
	if g.Code == "" {
		t.Fatalf("grant info without code: %+v", g)
	}
	if err := e.phone.GrantSigned(e.phID, "demo", "default", "newbie", true, g.Code); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "grant newbie"); err != nil {
		t.Fatal(err)
	}
	sv, _ := laptopView(t, e)
	if st := sv.State.StatusOf("newbie"); st != members.StatusMember {
		t.Fatalf("newbie %v", st)
	}
	if err := sv.VerifyFile(filepath.Join(sv.WrappedKeysDir, "default", "newbie.json")); err != nil {
		t.Fatal(err)
	}
	// now a member: plain Grant works in another env? (same env: no-op)
	if err := e.phone.Grant(e.phID, "demo", "default", "newbie"); err != nil {
		t.Fatal(err)
	}
	cleanClone(t, e.phone, e.phID)
}

func TestGrantSignedRefusesSwappedKey(t *testing.T) {
	e, _ := signedPhone(t, layoutOrg)
	addMachineFile(t, e, "newbie")
	lapChange(t, e, "vouch newbie", func(sv *vaultops.Signed) []vaultops.SignedWrite {
		w, err := sv.PrepareVouch("newbie", e.lapSigner(), vouchCode(t, sv, "newbie"))
		if err != nil {
			t.Fatal(err)
		}
		return []vaultops.SignedWrite{w}
	})
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	// someone with write access swaps newbie's keys (a new self-signed file)
	addMachineFile(t, e, "newbie")
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	for _, vouch := range []bool{false, true} {
		err := e.phone.GrantSigned(e.phID, "demo", "default", "newbie", vouch, "")
		if err == nil || !errors.Is(err, vaultops.ErrUnverified) {
			t.Fatalf("vouch=%v: swapped key granted: %v", vouch, err)
		}
	}
	if g := getGrantInfo(t, e.phone, e.phID, "newbie"); g.Status != statusUnverified || g.NeedsVouch || g.SigningFP != "" {
		t.Fatalf("grant info %+v", g)
	}
	cleanClone(t, e.phone, e.phID)
}

func TestGrantSignedRemovedRefused(t *testing.T) {
	e, _ := signedPhone(t, layoutOrg)
	addMachineFile(t, e, "gone")
	removeMachine(t, e, "gone")
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	g := getGrantInfo(t, e.phone, e.phID, "gone")
	if g.Status != statusRemoved || !g.Readmit || g.NeedsVouch {
		t.Fatalf("grant info %+v", g)
	}
	for _, vouch := range []bool{false, true} {
		err := e.phone.GrantSigned(e.phID, "demo", "default", "gone", vouch, "")
		if err == nil || !strings.Contains(err.Error(), "signed vault: machine gone was removed") {
			t.Fatalf("vouch=%v: removed machine: %v", vouch, err)
		}
	}
	cleanClone(t, e.phone, e.phID)
}

// optInWithPending: an unsigned org vault (laptop + phone granted) plus an
// unsigned "tablet" machine, switched to signed by the laptop: the phone
// and the tablet are pending members.
func optInWithPending(t *testing.T) (*orgEnv, string, vaultops.Signer, *types.MachineInfo) {
	t.Helper()
	e := setupOrg(t, true)
	_, tm := machineKeys(t, "tablet", true)
	remoteCommit(t, e.url, "add tablet", func(d string) {
		v, _ := signedCoreVault(d, layoutOrg)
		if err := v.AddMachine(tm); err != nil {
			t.Fatal(err)
		}
	})
	mk, _, _ := e.lap.masterKey(e.lapID, "demo", "default")
	id, lapBy := optInRemote(t, e.url, mk)
	return e, id, lapBy, tm
}

// orgChange makes a change on the org vault remote as by (laptop's trust).
func orgChange(t *testing.T, url, vaultID, msg string, fn func(sv *vaultops.Signed) []vaultops.SignedWrite) {
	t.Helper()
	remoteCommit(t, url, msg, func(d string) {
		v, _ := signedCoreVault(d, layoutOrg)
		tr := trust.New("laptop")
		tr.Pin(vaultID)
		sv, err := vaultops.OpenSigned(v, tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := vaultops.Apply(vaultops.Changes{Writes: fn(sv)}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestVouchPendingMember(t *testing.T) {
	e, id, lapBy, tm := optInWithPending(t)
	pi := e.phoneI
	e.phone.Sync(e.phID)
	if err := e.phone.TrustVault(e.phID, id, pi.id); err != nil {
		t.Fatal(err)
	}
	// locked: no signer
	if err := e.phone.Vouch(e.phID, "tablet", ""); !errors.Is(err, errLocked) {
		t.Fatalf("vouch while locked: %v", err)
	}
	// still pending itself: refused with the pending text
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Vouch(e.phID, "tablet", ""); err == nil || !strings.Contains(err.Error(), "is pending") {
		t.Fatalf("pending phone vouched: %v", err)
	}
	// the laptop vouches for the phone; the tablet publishes its key
	orgChange(t, e.url, id, "vouch phone", func(sv *vaultops.Signed) []vaultops.SignedWrite {
		w, err := sv.PrepareVouch(pi.id, lapBy, vouchCode(t, sv, pi.id))
		if err != nil {
			t.Fatal(err)
		}
		return []vaultops.SignedWrite{w}
	})
	var tabletKey *sign.PrivateKey
	remoteCommit(t, e.url, "tablet publishes", func(d string) {
		seed, _ := sign.GenerateSeed()
		m := *tm
		var err error
		if m.Signing, err = members.NewSigningInfo(&m, seed); err != nil {
			t.Fatal(err)
		}
		tabletKey, _ = sign.NewKeyFromSeed(seed)
		raw, _ := members.MarshalMachine(&m)
		data, err := members.SignMachineFile(raw, "tablet", tabletKey, id)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(d, "machines", "tablet.json"), data, 0o644)
	})
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	g := getGrantInfo(t, e.phone, e.phID, "tablet")
	if g.Status != statusPending || g.SigningFP != tabletKey.Public().Fingerprint() {
		t.Fatalf("tablet %+v", g)
	}
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Vouch(e.phID, "tablet", g.Code); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "vouch tablet"); err != nil {
		t.Fatal(err)
	}
	d := fresh(t, e.url)
	v, _ := signedCoreVault(d, layoutOrg)
	tr := trust.New("x")
	tr.Pin(id)
	sv, err := vaultops.OpenSigned(v, tr)
	if err != nil {
		t.Fatal(err)
	}
	if st := sv.State.StatusOf("tablet"); st != members.StatusMember {
		t.Fatalf("tablet %v", st)
	}
	if k, _ := sv.State.KeyOf("tablet"); !k.Equal(tabletKey.Public()) {
		t.Fatal("vouched another key")
	}
	if err := e.phone.Vouch(e.phID, "tablet", ""); err == nil || !strings.Contains(err.Error(), "already a member") {
		t.Fatalf("vouch of a member: %v", err)
	}
}

func TestRewrapSigned(t *testing.T) {
	e, pi := signedPhone(t, layoutOrg)
	// the laptop's wrap gets a wrong env_sig (does not verify)
	remoteCommit(t, e.url, "break laptop wrap", func(d string) {
		dir := filepath.Join(d, "demo", "wrapped_keys", "default")
		var lapW map[string]json.RawMessage
		b, _ := os.ReadFile(filepath.Join(dir, "laptop.json"))
		json.Unmarshal(b, &lapW)
		delete(lapW, "env_sig")
		out, _ := json.Marshal(lapW)
		os.WriteFile(filepath.Join(dir, "laptop.json"), out, 0o644)
	})
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	// a rewritten wrap file looks like a rotation to Sync: unlock again
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	var list []accessJSON
	s, _ := e.phone.ListAccess(e.phID, "demo", "default")
	json.Unmarshal([]byte(s), &list)
	for _, a := range list {
		if a.ID == "laptop" && (!a.CanRewrap || !strings.Contains(a.Reason, "environment signature")) {
			t.Fatalf("laptop %+v", a)
		}
	}
	if err := e.phone.Rewrap(e.phID, "demo", "default", "laptop"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "rewrap laptop"); err != nil {
		t.Fatal(err)
	}
	sv, _ := laptopView(t, e)
	seed, err := seal.UnsealSeed(e.lapI.s, e.lapI.blob)
	if err != nil {
		t.Fatal(err)
	}
	pq, _, _ := hybrid.NewMLKEMKeyFromSeed(seed)
	mk, err := sv.Unwrap("default", "laptop", e.lapI.ck, pq)
	if err != nil || string(mk) != string(e.mk) {
		t.Fatalf("laptop unwrap after rewrap: %v", err)
	}
	if err := e.phone.Rewrap(e.phID, "demo", "default", "laptop"); err == nil || !strings.Contains(err.Error(), "current wrap") {
		t.Fatalf("rewrap of a current wrap: %v", err)
	}
	if err := e.phone.Rewrap(e.phID, "demo", "default", "nobody"); err == nil {
		t.Fatal("rewrap of a machine without access")
	}
}

func TestPutUnsignedUnchanged(t *testing.T) {
	e := setupOrg(t, true)
	if err := e.phone.Put(e.phID, "demo", "default", "NEW_KEY", "v"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(e.phone.repoDir(e.phID), "demo", "secrets", "default", "NEW_KEY.enc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	json.Unmarshal(b, &m)
	if m["version"] != float64(2) || m["sig"] != nil || m["key_id"] != nil {
		t.Fatalf("unsigned secret %s", b)
	}
	if err := e.phone.Vouch(e.phID, "laptop", ""); err == nil {
		t.Fatal("vouch in an unsigned vault")
	}
	if err := e.phone.GrantSigned(e.phID, "demo", "default", "laptop", true, ""); err != nil {
		t.Fatalf("GrantSigned (unsigned) = Grant: %v", err)
	}
	if g := getGrantInfo(t, e.phone, e.phID, e.phoneI.id); g.Status != "" || g.NeedsVouch || g.PublicKeyFP == "" {
		t.Fatalf("grant info %+v", g)
	}
	for _, d := range []string{"sig", "trust"} {
		if _, err := os.Stat(filepath.Join(e.phone.dataDir, d)); !os.IsNotExist(err) {
			t.Fatalf("%s: %v", d, err)
		}
	}
}

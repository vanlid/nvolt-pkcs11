package mobile

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
)

// projectPath is a project file's path in a clone of e's remote.
func (e *signedEnv) projectPath(d string, rel ...string) string {
	v, _ := signedCoreVault(d, e.layout)
	return filepath.Join(append([]string{filepath.Dir(v.SecretsDir)}, rel...)...)
}

// forgeSecret changes the ciphertext of a secret on the remote (its
// signatures no longer verify).
func forgeSecret(t *testing.T, e *signedEnv, key string) {
	t.Helper()
	remoteCommit(t, e.url, "forge "+key, func(d string) {
		p := e.projectPath(d, "secrets", "default", key+".enc.json")
		var m map[string]any
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		json.Unmarshal(b, &m)
		junk := make([]byte, 24)
		rand.Read(junk)
		m["data"] = base64.StdEncoding.EncodeToString(junk)
		out, _ := json.Marshal(m)
		os.WriteFile(p, out, 0o644)
	})
}

// lapPut writes secrets as the laptop.
func lapPut(t *testing.T, e *signedEnv, kv ...string) {
	t.Helper()
	lapChange(t, e, "put", func(sv *vaultops.Signed) []vaultops.SignedWrite {
		var ws []vaultops.SignedWrite
		for i := 0; i < len(kv); i += 2 {
			w, err := sv.PutSecret("default", kv[i], kv[i+1], e.mk, e.lapSigner())
			if err != nil {
				t.Fatal(err)
			}
			ws = append(ws, w)
		}
		return ws
	})
}

type keyStatus struct {
	Name     string `json:"name"`
	Verified bool   `json:"verified"`
	Problem  string `json:"problem"`
}

func listKeysStatus(t *testing.T, c *Client, id, project string) []keyStatus {
	t.Helper()
	s, err := c.ListKeysStatus(id, project, "default")
	if err != nil {
		t.Fatal(err)
	}
	var out []keyStatus
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRevealSignedForgedRefused(t *testing.T) {
	for _, layout := range []string{layoutOrg, layoutFlat} {
		e, _ := signedPhone(t, layout)
		if v, err := e.phone.Reveal(e.phID, e.project, "default", "API_KEY"); err != nil || v != "v1" {
			t.Fatalf("%s: reveal %q %v", layout, v, err)
		}
		forgeSecret(t, e, "API_KEY")
		if err := e.phone.Sync(e.phID); err != nil {
			t.Fatal(err)
		}
		_, err := e.phone.Reveal(e.phID, e.project, "default", "API_KEY")
		if err == nil || !errors.Is(err, vaultops.ErrUnverified) || !strings.HasPrefix(err.Error(), "signed vault: ") ||
			!strings.Contains(err.Error(), "secrets/default/API_KEY.enc.json") {
			t.Fatalf("%s: forged secret: %v", layout, err)
		}
	}
}

func TestRevealStaleKeyMessage(t *testing.T) {
	e, pi := signedPhone(t, layoutOrg)
	var old []byte
	newKey := make([]byte, 32)
	rand.Read(newKey)
	lapChanges(t, e, "rotate", func(sv *vaultops.Signed) vaultops.Changes {
		old, _ = os.ReadFile(filepath.Join(sv.SecretsDir, "default", "API_KEY.enc.json"))
		p, err := sv.PrepareRotate("default", e.mk, newKey, e.lapSigner())
		if err != nil {
			t.Fatal(err)
		}
		return vaultops.Changes{Rotations: []*vaultops.RotatePlan{p}}
	})
	// the old secret file comes back (signed with the old key: still valid
	// signatures, older key)
	remoteCommit(t, e.url, "restore old file", func(d string) {
		os.WriteFile(e.projectPath(d, "secrets", "default", "API_KEY.enc.json"), old, 0o644)
	})
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	_, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY")
	if err == nil || !errors.Is(err, vaultops.ErrStaleKey) || !strings.HasPrefix(err.Error(), "signed vault: ") {
		t.Fatalf("stale secret: %v", err)
	}
	ks := listKeysStatus(t, e.phone, e.phID, "demo")
	// its signatures verify (only its key is older): listed as verified
	if len(ks) != 1 || !ks[0].Verified {
		t.Fatalf("status of a stale-key secret: %+v", ks)
	}
}

func TestListKeysStatusMarksUnverified(t *testing.T) {
	e, _ := signedPhone(t, layoutOrg)
	lapPut(t, e, "B_KEY", "b", "C_KEY", "c")
	forgeSecret(t, e, "B_KEY")
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	ks := listKeysStatus(t, e.phone, e.phID, "demo")
	if len(ks) != 3 || ks[0].Name != "API_KEY" || ks[1].Name != "B_KEY" || ks[2].Name != "C_KEY" {
		t.Fatalf("keys %+v", ks)
	}
	if !ks[0].Verified || ks[0].Problem != "" || ks[1].Verified || !strings.Contains(ks[1].Problem, "B_KEY.enc.json") || !ks[2].Verified {
		t.Fatalf("status %+v", ks)
	}
	// no unlock needed
	e.phone.Lock()
	if ks := listKeysStatus(t, e.phone, e.phID, "demo"); len(ks) != 3 || ks[1].Verified {
		t.Fatalf("locked %+v", ks)
	}
	// ListKeys is unchanged
	if k := js(t)(e.phone.ListKeys(e.phID, "demo", "default")); len(k) != 3 {
		t.Fatalf("ListKeys %v", k)
	}
}

// addMachineFile writes a self-signed machine file for a new machine id on
// the remote and returns its signing key.
func addMachineFile(t *testing.T, e *signedEnv, id string) *sign.PrivateKey {
	t.Helper()
	_, om := laptop(t)
	om.ID, om.Hostname = id, id
	seed, _ := sign.GenerateSeed()
	var err error
	if om.Signing, err = members.NewSigningInfo(om, seed); err != nil {
		t.Fatal(err)
	}
	k, _ := sign.NewKeyFromSeed(seed)
	remoteCommit(t, e.url, "add "+id, func(d string) {
		raw, _ := members.MarshalMachine(om)
		data, err := members.SignMachineFile(raw, id, k, e.vaultID)
		if err != nil {
			t.Fatal(err)
		}
		v, _ := signedCoreVault(d, e.layout)
		os.WriteFile(filepath.Join(v.MachinesDir, id+".json"), data, 0o644)
	})
	return k
}

func addForgedMachine(t *testing.T, e *signedEnv, id string) {
	t.Helper()
	remoteCommit(t, e.url, "forged "+id, func(d string) {
		v, _ := signedCoreVault(d, e.layout)
		os.WriteFile(filepath.Join(v.MachinesDir, id+".json"), []byte(`{"id":"`+id+`","hostname":"evil","key_type":"p256"}`), 0o644)
	})
}

// removeMachine: the laptop vouches for id (if needed) and removes it.
func removeMachine(t *testing.T, e *signedEnv, id string) {
	t.Helper()
	lapChange(t, e, "vouch "+id, func(sv *vaultops.Signed) []vaultops.SignedWrite {
		if sv.State.StatusOf(id) == members.StatusMember {
			return nil
		}
		w, err := sv.PrepareVouch(id, e.lapSigner(), vouchCode(t, sv, id))
		if err != nil {
			t.Fatal(err)
		}
		return []vaultops.SignedWrite{w}
	})
	lapChange(t, e, "remove "+id, func(sv *vaultops.Signed) []vaultops.SignedWrite {
		w, err := sv.PrepareRemoval(id, e.lapSigner())
		if err != nil {
			t.Fatal(err)
		}
		return []vaultops.SignedWrite{w}
	})
}

func TestListMachinesStatus(t *testing.T) {
	e, pi := signedPhone(t, layoutOrg)
	addMachineFile(t, e, "newbie")
	addMachineFile(t, e, "gone")
	removeMachine(t, e, "gone")
	addForgedMachine(t, e, "forged")
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	s, err := e.phone.ListMachines(e.phID)
	if err != nil {
		t.Fatal(err)
	}
	var ms []machineJSON
	json.Unmarshal([]byte(s), &ms)
	got := map[string]machineJSON{}
	for _, m := range ms {
		got[m.ID] = m
	}
	want := map[string]string{"laptop": statusMember, pi.id: statusMember, "newbie": statusNotMember, "gone": statusRemoved, "forged": statusUnverified}
	if len(ms) != len(want) {
		t.Fatalf("machines %s", s)
	}
	for id, st := range want {
		m := got[id]
		if m.Status != st || (st == statusUnverified) != (m.Problem != "") {
			t.Fatalf("%s: %+v", id, m)
		}
	}
	if got[pi.id].KeyType != "p256" || !got[pi.id].HasPQ {
		t.Fatalf("phone %+v", got[pi.id])
	}
}

func TestListAccessMemberStatus(t *testing.T) {
	e, pi := signedPhone(t, layoutOrg)
	addMachineFile(t, e, "newbie")
	addMachineFile(t, e, "gone")
	removeMachine(t, e, "gone")
	addForgedMachine(t, e, "forged")
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	rows := map[string]accessJSON{}
	s, err := e.phone.ListAccess(e.phID, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	var list []accessJSON
	json.Unmarshal([]byte(s), &list)
	for _, a := range list {
		rows[a.ID] = a
	}
	for id, w := range map[string]struct {
		status           string
		access, canGrant bool
	}{
		"laptop": {statusMember, true, false},
		pi.id:    {statusMember, true, false},
		"newbie": {statusNotMember, false, true},
		"gone":   {statusRemoved, false, false},
		"forged": {statusUnverified, false, false},
	} {
		a := rows[id]
		if a.MemberStatus != w.status || a.HasAccess != w.access || a.CanGrant != w.canGrant {
			t.Fatalf("%s: %+v", id, a)
		}
		if a.HasAccess && (a.WrapScheme != schemeV3 || a.Reason != reasonHasAccess || a.CanRewrap) {
			t.Fatalf("%s: %+v", id, a)
		}
		if !a.HasAccess && !a.CanGrant && a.Reason == "" {
			t.Fatalf("%s: no reason: %+v", id, a)
		}
	}
	if list[0].ID != "newbie" {
		t.Fatalf("order %s", s)
	}
}

// Unsigned vaults: the listings' JSON is exactly what 1.0.25.3 wrote (the
// new fields are absent; "code" is 1.0.25.3's machine code).
func TestListingsUnsignedUnchanged(t *testing.T) {
	e := setupOrg(t, true)
	s, err := e.phone.ListMachines(e.phID)
	if err != nil {
		t.Fatal(err)
	}
	type oldMachine struct {
		ID       string   `json:"id"`
		Hostname string   `json:"hostname"`
		KeyType  string   `json:"key_type"`
		HasPQ    bool     `json:"has_pq"`
		Code     string   `json:"code"`
		Tags     []string `json:"tags"` // A10 (rc1)
	}
	code := func(id string) string {
		t.Helper()
		v, _, err := e.phone.vaultFor(e.phID, "")
		if err != nil {
			t.Fatal(err)
		}
		ms, err := v.ListMachines()
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ms {
			if m.ID == id {
				c, err := vaultops.MachineCode(m)
				if err != nil || c == "" {
					t.Fatalf("code of %s: %q %v", id, c, err)
				}
				return c
			}
		}
		t.Fatalf("no machine %s", id)
		return ""
	}
	want, _ := json.Marshal([]oldMachine{{"laptop", "laptop", "rsa", true, code("laptop"), []string{"sw", "pq:sw"}},
		{e.phoneI.id, "Pixel", "p256", true, code(e.phoneI.id), []string{"sw", "pq:sw"}}})
	if s != string(want) {
		t.Fatalf("ListMachines\n got %s\nwant %s", s, want)
	}
	a, err := e.phone.ListAccess(e.phID, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(a, "member_status") || strings.Contains(a, `"status"`) || strings.Contains(a, `"problem"`) {
		t.Fatalf("ListAccess %s", a)
	}
	var rows []map[string]any
	json.Unmarshal([]byte(a), &rows)
	for _, r := range rows {
		if len(r) != 12 { // 1.0.25.3: 10 + the machine code + tags (A10)
			t.Fatalf("ListAccess fields %v", r)
		}
	}
	ks := listKeysStatus(t, e.phone, e.phID, "demo")
	if len(ks) != 1 || !ks[0].Verified || ks[0].Problem != "" {
		t.Fatalf("ListKeysStatus %+v", ks)
	}
	if v, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); err != nil || v != "v1" {
		t.Fatalf("reveal %q %v", v, err)
	}
}

// A pending member (vault switched by the laptop) reads after TrustVault
// without a signing key of its own.
func TestRevealSignedPending(t *testing.T) {
	e := setupOrg(t, true)
	mk, _, _ := e.lap.masterKey(e.lapID, "demo", "default")
	id, _ := optInRemote(t, e.url, mk)
	pi := e.phoneI
	e.phone.Sync(e.phID)
	if err := e.phone.TrustVault(e.phID, id, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Unlock(e.phID, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if v, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); err != nil || v != "v1" {
		t.Fatalf("reveal %q %v", v, err)
	}
}

// vouchCode is the v2 machine code of id's machine file in sv: what a member
// confirms on the device before vouching (review 25.4 A2).
func vouchCode(t *testing.T, sv *vaultops.Signed, id string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(sv.MachinesDir, id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := members.VerifyMachineFile(data, id, sv.VaultID)
	if err != nil {
		t.Fatal(err)
	}
	c, err := vaultops.MachineCodeV2(m)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// ownCode is the machine code the device shows on its own machine screen
// (OwnMachine: computed from its own keys and its own signing key).
func ownCode(t *testing.T, c *Client, repo string, pi *identity) string {
	t.Helper()
	out, err := c.OwnMachine(repo, pi.id, pi.ck, pi.s, pi.blob)
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		Code    string `json:"code"`
		Signing string `json:"signing"`
	}
	if err := json.Unmarshal([]byte(out), &o); err != nil {
		t.Fatal(err)
	}
	return o.Code
}

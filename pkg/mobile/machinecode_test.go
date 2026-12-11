package mobile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/link"
	"github.com/iluxav/nvolt/pkg/core/seal"
	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

type ownJSON struct {
	ID        string   `json:"id"`
	Code      string   `json:"code"`
	Link      string   `json:"link"`
	InVault   bool     `json:"in_vault"`
	VaultCode string   `json:"vault_code"`
	Tags      []string `json:"tags"`
}

func ownMachine(t *testing.T, c *Client, repoID string, i *identity) ownJSON {
	t.Helper()
	s, err := c.OwnMachine(repoID, i.id, i.ck, i.s, i.blob)
	if err != nil {
		t.Fatal(err)
	}
	var o ownJSON
	if err := json.Unmarshal([]byte(s), &o); err != nil {
		t.Fatalf("%s: %v", s, err)
	}
	return o
}

func codeOf(t *testing.T, list string, id string) string {
	t.Helper()
	var ms []machineJSON
	if err := json.Unmarshal([]byte(list), &ms); err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.ID == id {
			return m.Code
		}
	}
	t.Fatalf("%s not in %s", id, list)
	return ""
}

// The phone's own QR (from its own keys) matches what the laptop sees in
// git for it: ListMachines, ListAccess and the payload agree.
func TestOwnMachineMatchesListings(t *testing.T) {
	e := setupOrg(t, false)
	o := ownMachine(t, e.phone, e.phID, e.phoneI)
	if !o.InVault || o.VaultCode != o.Code || o.ID != e.phoneI.id {
		t.Fatalf("own %+v", o)
	}
	if _, err := hybrid.ParseMachineCode(o.Code); err != nil {
		t.Fatal(err)
	}
	pm, err := link.ParseMachine(o.Link)
	if err != nil || pm.ID != o.ID || pm.Code != o.Code {
		t.Fatalf("link %q: %+v %v", o.Link, pm, err)
	}
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	list, err := e.lap.ListMachines(e.lapID)
	if err != nil {
		t.Fatal(err)
	}
	if got := codeOf(t, list, o.ID); got != o.Code {
		t.Fatalf("laptop sees %s, phone shows %s", got, o.Code)
	}
	rows := listAccess(t, e.lap, e.lapID)
	found := false
	for _, r := range rows {
		if r.ID == o.ID {
			found = true
			if r.Code != o.Code {
				t.Fatalf("ListAccess code %s, want %s", r.Code, o.Code)
			}
		}
	}
	if !found {
		t.Fatal("phone not in ListAccess")
	}
	// ParseMachineLink on the scanning side
	pj, err := ParseMachineLink(o.Link)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct{ ID, Code, Vault string }
	json.Unmarshal([]byte(pj), &parsed)
	if parsed.ID != o.ID || parsed.Code != o.Code || strings.Contains(pj, "vault") {
		t.Fatalf("ParseMachineLink = %s", pj)
	}
}

// A planted record (another pq key under the phone's ID, as anyone with push
// access could write) shows a different code on the laptop; the phone's own
// QR still shows the device's real code and reports the mismatch.
func TestOwnMachineDetectsTamperedRecord(t *testing.T) {
	e := setupOrg(t, false)
	before := ownMachine(t, e.phone, e.phID, e.phoneI)
	dir := e.lap.repoDir(e.lapID)
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "machines", e.phoneI.id+".json")
	var m types.MachineInfo
	b, _ := os.ReadFile(p)
	json.Unmarshal(b, &m)
	_, other := machineKeys(t, "x", true)
	m.PQ = other.PQ
	writeJSON(t, p, &m)
	if err := e.lap.Push(e.lapID, "plant"); err != nil {
		t.Fatal(err)
	}
	list, _ := e.lap.ListMachines(e.lapID)
	if codeOf(t, list, e.phoneI.id) == before.Code {
		t.Fatal("a different pq key kept the code")
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	after := ownMachine(t, e.phone, e.phID, e.phoneI)
	if after.Code != before.Code || !after.InVault || after.VaultCode == after.Code {
		t.Fatalf("after tamper: %+v (before %+v)", after, before)
	}
}

func TestOwnMachineErrors(t *testing.T) {
	e := setupOrg(t, false)
	i := e.phoneI
	// a sealer that cannot open the blob: error, no code
	if _, err := e.phone.OwnMachine(e.phID, i.id, i.ck, softSealer(t), i.blob); err == nil {
		t.Fatal("wrong sealer accepted")
	}
	// another device key under this ID: refused (not this device's record)
	if s, err := e.phone.OwnMachine(e.phID, i.id, newP256(t), i.s, i.blob); err == nil {
		t.Fatalf("other classical key accepted: %s", s)
	}
	if _, err := e.phone.OwnMachine(e.phID, "a/b", i.ck, i.s, i.blob); err == nil {
		t.Fatal("bad id accepted")
	}
	if _, err := e.phone.OwnMachine(e.phID, i.id, nil, i.s, i.blob); err == nil {
		t.Fatal("nil key accepted")
	}
	// removed from the vault: still shows the code, in_vault false
	dir := e.phone.repoDir(e.phID)
	os.Remove(filepath.Join(dir, "machines", i.id+".json"))
	o := ownMachine(t, e.phone, e.phID, i)
	if o.InVault || o.VaultCode != "" || o.Code == "" {
		t.Fatalf("removed: %+v", o)
	}
}

func TestListMachinesCodes(t *testing.T) {
	e := setupAccess(t)
	list, err := e.phone.ListMachines(e.phID)
	if err != nil {
		t.Fatal(err)
	}
	var ms []machineJSON
	json.Unmarshal([]byte(list), &ms)
	v, _, _ := e.phone.vaultFor(e.phID, "")
	recs, _ := v.ListMachines()
	byID := map[string]*types.MachineInfo{}
	for _, r := range recs {
		byID[r.ID] = r
	}
	for _, m := range ms {
		want, err := vaultops.MachineCode(byID[m.ID])
		if err != nil {
			want = ""
		}
		if m.Code != want {
			t.Errorf("%s: code %q, want %q", m.ID, m.Code, want)
		}
	}
	// p256old has an unreadable key: listed without a code
	if c := codeOf(t, list, "p256old"); c != "" {
		t.Errorf("p256old code %q", c)
	}
	if c := codeOf(t, list, "rsa1"); c == "" {
		t.Error("classical-only rsa1 has no code")
	}
}

func TestNormalizeMachineCodeAndParseErrors(t *testing.T) {
	c, err := NormalizeMachineCode(" px2w ymbw-cdfx kmh8 ybfo ")
	if err != nil || c != "PX2W-YMBW-CDFX-KMH8-YBF0" {
		t.Fatalf("%q %v", c, err)
	}
	if _, err := NormalizeMachineCode("PX2W"); err == nil {
		t.Fatal("short code accepted")
	}
	if _, err := ParseMachineLink("nvolt://add?repo=https://github.com/o/r&token=ghp_secret1"); err == nil ||
		strings.Contains(err.Error(), "ghp_secret1") {
		t.Fatalf("repo link: %v", err)
	}
	if s, err := BuildMachineLink("m-a", "px2wymbwcdfxkmh8ybf0"); err != nil || s != "nvolt://machine?id=m-a&fp=PX2W-YMBW-CDFX-KMH8-YBF0" {
		t.Fatalf("BuildMachineLink = %q %v", s, err)
	}
}

// namedSealer is a software sealer under another name (the phones' names).
type namedSealer struct {
	Sealer
	name string
}

func (n namedSealer) Name() string { return n.name }

func tagsOf(t *testing.T, list string, id string) []string {
	t.Helper()
	var ms []machineJSON
	if err := json.Unmarshal([]byte(list), &ms); err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.ID == id {
			return m.Tags
		}
	}
	t.Fatalf("%s not in %s", id, list)
	return nil
}

// A10: protection tags in the listings (from the records, as the CLI's
// machine list) and on "This device's code" (from the device's own sealer).
func TestMachineTags(t *testing.T) {
	e := setupOrg(t, false)
	list, err := e.phone.ListMachines(e.phID)
	if err != nil {
		t.Fatal(err)
	}
	// the test phone joined with the software sealer
	if got := tagsOf(t, list, e.phoneI.id); strings.Join(got, ",") != "sw,pq:sw" {
		t.Errorf("phone tags %v", got)
	}
	if got := tagsOf(t, list, "laptop"); len(got) == 0 || got[0] != "sw" {
		t.Errorf("laptop tags %v", got)
	}
	for _, r := range listAccess(t, e.phone, e.phID) {
		if len(r.Tags) == 0 {
			t.Errorf("access row %s without tags", r.ID)
		}
	}
	o := ownMachine(t, e.phone, e.phID, e.phoneI)
	if strings.Join(o.Tags, ",") != "sw,pq:sw" {
		t.Errorf("own tags %v", o.Tags)
	}
	for name, want := range map[string]string{"strongbox": "hw,pq:strongbox", "keychain": "hw,pq:keychain"} {
		i := *e.phoneI
		i.s = namedSealer{e.phoneI.s, name}
		// the sealed blob's header names the sealer: seal again under the new name
		seed, err := seal.UnsealSeed(e.phoneI.s, e.phoneI.blob)
		if err != nil {
			t.Fatal(err)
		}
		if i.blob, err = seal.SealSeed(i.s, seed); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(ownMachine(t, e.phone, e.phID, &i).Tags, ","); got != want {
			t.Errorf("%s: own tags %s, want %s", name, got, want)
		}
	}
}

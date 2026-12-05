package mobile

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/iluxav/nvolt/pkg/core/vaultops"
	"github.com/iluxav/nvolt/pkg/types"
)

type pendingJSON struct {
	Pending bool `json:"pending"`
	Removed []struct {
		MachineID string    `json:"machine_id"`
		RemovedAt time.Time `json:"removed_at"`
		RemovedBy string    `json:"removed_by"`
	} `json:"removed"`
}

func rotationPending(t *testing.T, c *Client, id string) pendingJSON {
	t.Helper()
	s, err := c.RotationPending(id, "demo", "default")
	if err != nil {
		t.Fatal(err)
	}
	var p pendingJSON
	if err := json.Unmarshal([]byte(s), &p); err != nil || p.Removed == nil {
		t.Fatalf("%s: %v", s, err)
	}
	return p
}

// setupRevoke: setupOrg plus machine x1 (rsa+pq) granted on demo/default,
// all synced to the phone.
func setupRevoke(t *testing.T) (*orgEnv, *identity) {
	t.Helper()
	e := setupOrg(t, true)
	x1, m := machineKeys(t, "x1", true)
	dir := e.lap.repoDir(e.lapID)
	v := vaultops.Vault{MachinesDir: filepath.Join(dir, "machines")}
	if err := v.AddMachine(m); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Grant(e.lapID, "demo", "default", "x1"); err != nil {
		t.Fatal(err)
	}
	if err := e.lap.Push(e.lapID, "add x1"); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Sync(e.phID); err != nil {
		t.Fatal(err)
	}
	return e, x1
}

func commitCount(t *testing.T, dir string) int {
	t.Helper()
	r, err := git.PlainOpen(dir)
	if err != nil {
		t.Fatal(err)
	}
	it, err := r.Log(&git.LogOptions{})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	it.ForEach(func(*object.Commit) error { n++; return nil })
	return n
}

func TestRevokeWithRotate(t *testing.T) {
	e, x1 := setupRevoke(t)
	before := commitCount(t, fresh(t, e.url))
	if err := e.phone.Revoke(e.phID, "demo", "default", `["x1","laptop"]`, true); err != nil {
		t.Fatal(err)
	}
	// the phone keeps working with the new key it holds in memory
	if v, err := e.phone.Reveal(e.phID, "demo", "default", "API_KEY"); err != nil || v != "v1" {
		t.Fatalf("reveal after revoke: %q %v", v, err)
	}
	if err := e.phone.Push(e.phID, "revoke x1, laptop"); err != nil {
		t.Fatal(err)
	}
	obs := fresh(t, e.url)
	if n := commitCount(t, obs); n != before+1 {
		t.Fatalf("want one commit, %d -> %d", before, n)
	}
	for _, id := range []string{"x1", "laptop"} {
		if _, err := os.Stat(filepath.Join(obs, "demo", "wrapped_keys", "default", id+".json")); !os.IsNotExist(err) {
			t.Fatalf("%s wrap still pushed", id)
		}
		if _, err := os.Stat(filepath.Join(obs, "machines", id+".json")); err != nil {
			t.Fatalf("machine file of %s removed by an env revoke: %v", id, err)
		}
	}
	var ki types.KeyInfo
	b, _ := os.ReadFile(filepath.Join(obs, "demo", "keyinfo.json"))
	if json.Unmarshal(b, &ki); ki.Version != 2 || len(ki.RotationHistory) != 1 {
		t.Fatalf("keyinfo %s", b)
	}
	// x1 has no access any more; the phone unlocks the rotated key afresh
	c := NewClient(t.TempDir(), "")
	id, _ := c.AddRepo(e.url)
	if err := c.Unlock(id, "demo", "default", "x1", x1.ck, x1.s, x1.blob); err == nil {
		t.Fatal("revoked machine unlocked")
	}
	pi := e.phoneI
	if err := c.Unlock(id, "demo", "default", pi.id, pi.ck, pi.s, pi.blob); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Reveal(id, "demo", "default", "API_KEY"); err != nil || v != "v1" {
		t.Fatalf("%q %v", v, err)
	}
	if p := rotationPending(t, c, id); p.Pending {
		t.Fatalf("pending after rotate %+v", p)
	}
}

func TestRevokeWithoutRotateMarksPending(t *testing.T) {
	e, _ := setupRevoke(t)
	if p := rotationPending(t, e.phone, e.phID); p.Pending || len(p.Removed) != 0 {
		t.Fatalf("fresh %+v", p)
	}
	if err := e.phone.Revoke(e.phID, "demo", "default", `["x1"]`, false); err != nil {
		t.Fatal(err)
	}
	if err := e.phone.Push(e.phID, "revoke x1 (rotation pending)"); err != nil {
		t.Fatal(err)
	}
	// key unchanged: the laptop still reveals after syncing, x1's wrap is gone
	if err := e.lap.Sync(e.lapID); err != nil {
		t.Fatal(err)
	}
	if v, err := e.lap.Reveal(e.lapID, "demo", "default", "API_KEY"); err != nil || v != "v1" {
		t.Fatalf("%q %v", v, err)
	}
	if _, err := os.Stat(filepath.Join(e.lap.repoDir(e.lapID), "demo", "wrapped_keys", "default", "x1.json")); !os.IsNotExist(err) {
		t.Fatal("x1 wrap kept")
	}
	p := rotationPending(t, e.lap, e.lapID)
	if !p.Pending || len(p.Removed) != 1 || p.Removed[0].MachineID != "x1" || p.Removed[0].RemovedBy != e.phoneI.id || p.Removed[0].RemovedAt.IsZero() {
		t.Fatalf("pending %+v", p)
	}
	// a revoke with rotation clears it
	if err := e.lap.Revoke(e.lapID, "demo", "default", `["`+e.phoneI.id+`"]`, true); err != nil {
		t.Fatal(err)
	}
	if p := rotationPending(t, e.lap, e.lapID); p.Pending || len(p.Removed) != 0 {
		t.Fatalf("after rotate %+v", p)
	}
}

func snapshotClone(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		b, _ := os.ReadFile(p)
		out[p] = string(b)
		return nil
	})
	return out
}

func TestRevokeRefusalsWriteNothing(t *testing.T) {
	e, _ := setupRevoke(t)
	dir := e.phone.repoDir(e.phID)
	before := snapshotClone(t, dir)
	locked := NewClient(t.TempDir(), "")
	lid, _ := locked.AddRepo(e.url)
	if err := locked.Revoke(lid, "demo", "default", `["x1"]`, false); !errors.Is(err, errLocked) {
		t.Fatalf("locked: %v", err)
	}
	for _, tc := range []struct {
		ids, want string
	}{
		{`["` + e.phoneI.id + `"]`, "itself"},
		{`["x1","` + e.phoneI.id + `"]`, "itself"},
		{`["nobody"]`, "no access"},
		{`[]`, "no machine"},
		{`not json`, "machine IDs"},
		{`["../x"]`, "invalid"},
	} {
		for _, rotate := range []bool{false, true} {
			if err := e.phone.Revoke(e.phID, "demo", "default", tc.ids, rotate); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("revoke %s rotate=%v: %v (want %q)", tc.ids, rotate, err, tc.want)
			}
		}
	}
	after := snapshotClone(t, dir)
	if len(after) != len(before) {
		t.Fatalf("file set changed %d -> %d", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("changed %s", p)
		}
	}
	if _, err := e.phone.RotationPending(e.phID, "demo", "../x"); err == nil {
		t.Fatal("bad env accepted")
	}
}

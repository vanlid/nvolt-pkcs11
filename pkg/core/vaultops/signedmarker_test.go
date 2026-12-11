package vaultops

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

func TestListMachinesSkipsSignedMarker(t *testing.T) {
	for _, v := range []Vault{newOrgVault(t, "proj"), newProjectVault(t)} {
		if err := EnsureSignedMarker(v.MachinesDir); err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string][]byte{
			model.MarkerFileName:       model.MarkerContent(isProjectVault(v.MachinesDir)),
			model.SignedMarkerFileName: model.SignedMarkerContent(isProjectVault(v.MachinesDir)),
		} {
			b, err := os.ReadFile(filepath.Join(v.MachinesDir, name))
			if err != nil || !bytes.Equal(b, want) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		saveMachine(t, v, p256Machine(t, "m1", true).m)
		ms, err := v.ListMachines()
		if err != nil || len(ms) != 1 || ms[0].ID != "m1" {
			t.Fatalf("%v %v", ms, err)
		}
	}
}

func TestAddMachineRefusesSignedMarkerName(t *testing.T) {
	v := newOrgVault(t, "proj")
	err := v.AddMachine(&types.MachineInfo{ID: "!requires-pqvolt-signed"})
	if err == nil || err.Error() != `add machine: invalid machine id "!requires-pqvolt-signed"` {
		t.Fatalf("got %v", err)
	}
}

// Upstream compatibility: an unsigned vault written by the unchanged code
// paths carries none of the signed-vault files or fields (no members/,
// keyinfo/, rotation-pending/, signed marker; wraps without key_id; machine
// files without signing; policy without signed).
func TestUnsignedVaultFilesUnchanged(t *testing.T) {
	v := newOrgVault(t, "app")
	a, b := p256Machine(t, "a", true), rsaMachine(t, "b", false)
	for _, m := range []*fixture{a, b} {
		if err := v.AddMachine(m.m); err != nil {
			t.Fatal(err)
		}
	}
	k1, k2 := masterKey(t), masterKey(t)
	if err := v.WrapAll([]*types.MachineInfo{a.m, b.m}, "prod", k1, "a"); err != nil {
		t.Fatal(err)
	}
	if err := model.SavePolicy(v.machinesParent(), model.Policy{MinScheme: "v1"}); err != nil {
		t.Fatal(err)
	}
	if err := v.Rotate("prod", k1, k2, "a"); err != nil {
		t.Fatal(err)
	}
	if IsSigned(v) {
		t.Fatal("unsigned vault reported signed")
	}
	root := v.machinesParent()
	for p, content := range snapshot(t, root) {
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		for _, bad := range []string{"members/", "keyinfo/", "rotation-pending/", model.SignedMarkerFileName} {
			if strings.Contains(rel, bad) {
				t.Fatalf("%s in an unsigned vault", rel)
			}
		}
		for _, field := range []string{`"signing"`, `"sig"`, `"env_sig"`, `"signed"`} {
			if strings.Contains(content, field) {
				t.Fatalf("%s has %s", rel, field)
			}
		}
		if strings.HasPrefix(rel, "app/wrapped_keys/") && strings.Contains(content, `"key_id"`) {
			t.Fatalf("%s: wrap with key_id", rel)
		}
	}
	// The v2 wrap has exactly the fields it had before 1.0.25.4.
	w := readJSONMap(t, wrapPath(v, "prod", "a"))
	var keys []string
	for k := range w {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if got := strings.Join(keys, ","); got != "classical,granted_at,granted_by,machine_id,nonce,pq,scheme,version,wrapped_key" {
		t.Fatalf("v2 wrap fields %s", got)
	}
}

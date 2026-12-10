package vaultops

import (
	"bytes"
	"os"
	"path/filepath"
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

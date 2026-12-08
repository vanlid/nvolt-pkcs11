package vaultops

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

// revFixture is rotFixture plus machine d (rsa) with access to prod.
func newRevFixture(t *testing.T) (*rotFixture, *fixture) {
	t.Helper()
	f := newRotFixture(t)
	d := rsaMachine(t, "d", false)
	saveMachine(t, f.v, d.m)
	if _, err := f.v.Grant("prod", "d", f.oldKey, "a"); err != nil {
		t.Fatal(err)
	}
	return f, d
}

func machinePath(v Vault, id string) string { return filepath.Join(v.MachinesDir, id+".json") }

func TestRevokeRotatesOnceWithoutRevoked(t *testing.T) {
	f, _ := newRevFixture(t)
	newKey := masterKey(t)
	p, err := f.v.PrepareRevoke("prod", f.oldKey, newKey, "a", []string{"d", "b"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Revoked(), ",") != "b,d" || strings.Join(p.Machines(), ",") != "a" {
		t.Fatalf("revoked %v machines %v", p.Revoked(), p.Machines())
	}
	if !exists(wrapPath(f.v, "prod", "b")) {
		t.Fatal("prepare wrote something")
	}
	err = Apply(Changes{Rotations: []*RotatePlan{p}, Remove: []string{machinePath(f.v, "b"), machinePath(f.v, "d")}})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"b", "d"} {
		if exists(wrapPath(f.v, "prod", id)) || exists(machinePath(f.v, id)) {
			t.Fatalf("%s not removed", id)
		}
	}
	k, err := f.v.Unwrap("prod", "a", f.a.ck, f.a.pq)
	if err != nil || !bytes.Equal(k, newKey) {
		t.Fatalf("a: %v", err)
	}
	for name, val := range f.values {
		if got, err := openSecret(newKey, mustRead(t, filepath.Join(f.v.SecretsDir, "prod", name+".enc.json"))); err != nil || got != val {
			t.Fatalf("%s: %q %v", name, got, err)
		}
	}
	var ki types.KeyInfo
	json.Unmarshal(mustRead(t, f.v.KeyInfoPath()), &ki)
	if ki.Version != 2 || len(ki.RotationHistory) != 1 {
		t.Fatalf("keyinfo %+v", ki)
	}
	if left, _ := f.v.RotationLeftovers(); len(left) != 0 {
		t.Fatalf("leftovers %v", left)
	}
}

func TestPrepareRevokeRefusals(t *testing.T) {
	f, _ := newRevFixture(t)
	root := filepath.Dir(f.v.MachinesDir)
	before := snapshot(t, root)
	for _, tc := range []struct {
		revoke []string
		want   string
	}{
		{[]string{"a"}, "itself"},
		{[]string{"c"}, "no access"},
		{[]string{"zz"}, "no access"},
		{nil, "nothing to revoke"},
	} {
		if _, err := f.v.PrepareRevoke("prod", f.oldKey, masterKey(t), "a", tc.revoke); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v (want %q)", tc.revoke, err, tc.want)
		}
	}
	after := snapshot(t, root)
	if len(after) != len(before) {
		t.Fatal("refusal wrote files")
	}
}

func TestHoldersAfter(t *testing.T) {
	f, _ := newRevFixture(t)
	// a stale wrap of an unregistered machine does not hold access
	os.WriteFile(wrapPath(f.v, "prod", "gone"), mustRead(t, wrapPath(f.v, "prod", "b")), 0o644)
	h, err := f.v.HoldersAfter("prod", []string{"b"})
	if err != nil || strings.Join(h, ",") != "a,d" {
		t.Fatalf("%v %v", h, err)
	}
	h, err = f.v.HoldersAfter("prod", []string{"a", "b", "d"})
	if err != nil || len(h) != 0 {
		t.Fatalf("%v %v", h, err)
	}
	if h, err := f.v.HoldersAfter("nope", nil); err != nil || len(h) != 0 {
		t.Fatalf("missing env %v %v", h, err)
	}
}

func TestRotationPendingMarker(t *testing.T) {
	f, _ := newRevFixture(t)
	devKey := masterKey(t)
	if err := f.v.WrapAll([]*types.MachineInfo{f.a.m, f.b.m}, "dev", devKey, "a"); err != nil {
		t.Fatal(err)
	}
	if pend, err := f.v.RotationPending(); err != nil || len(pend) != 0 {
		t.Fatalf("fresh vault pending %v %v", pend, err)
	}
	when := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	err := Apply(Changes{
		Remove: []string{wrapPath(f.v, "prod", "b"), wrapPath(f.v, "dev", "b"), machinePath(f.v, "b")},
		Pending: []PendingRemoval{
			{Vault: f.v, Env: "prod", Removal: Removal{MachineID: "b", RemovedAt: when, RemovedBy: "a"}},
			{Vault: f.v, Env: "dev", Removal: Removal{MachineID: "b", RemovedAt: when, RemovedBy: "a"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if exists(wrapPath(f.v, "prod", "b")) || exists(machinePath(f.v, "b")) {
		t.Fatal("not removed")
	}
	// later no-rotate removal of d appends
	if err := Apply(Changes{Remove: []string{wrapPath(f.v, "prod", "d")},
		Pending: []PendingRemoval{{Vault: f.v, Env: "prod", Removal: Removal{MachineID: "d", RemovedAt: when.Add(time.Hour), RemovedBy: "a"}}}}); err != nil {
		t.Fatal(err)
	}
	raw := readJSONMap(t, f.v.PendingPath())
	if raw["version"].(float64) != 1 {
		t.Fatalf("pending file %v", raw)
	}
	pend, err := f.v.RotationPending()
	if err != nil {
		t.Fatal(err)
	}
	if len(pend["prod"]) != 2 || pend["prod"][0] != (Removal{MachineID: "b", RemovedAt: when, RemovedBy: "a"}) ||
		pend["prod"][1].MachineID != "d" || len(pend["dev"]) != 1 {
		t.Fatalf("pending %+v", pend)
	}
	// rotating prod clears only prod
	p, err := f.v.PrepareRotate("prod", f.oldKey, masterKey(t), "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyRotations(p); err != nil {
		t.Fatal(err)
	}
	if pend, _ := f.v.RotationPending(); len(pend) != 1 || len(pend["dev"]) != 1 {
		t.Fatalf("after prod rotate %+v", pend)
	}
	p, err = f.v.PrepareRotate("dev", devKey, masterKey(t), "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyRotations(p); err != nil {
		t.Fatal(err)
	}
	if exists(f.v.PendingPath()) {
		t.Fatal("empty pending file kept")
	}
}

// Every Apply failure leaves the vault byte-identical: removed files are
// restored, the pending file is not written.
func TestApplyFailureRestoresEverything(t *testing.T) {
	for _, failAt := range []string{"rename", "remove"} {
		t.Run(failAt, func(t *testing.T) {
			f, _ := newRevFixture(t)
			root := filepath.Dir(f.v.MachinesDir)
			before := snapshot(t, root)
			p, err := f.v.PrepareRevoke("prod", f.oldKey, masterKey(t), "a", []string{"b"})
			if err != nil {
				t.Fatal(err)
			}
			removes := 0
			if failAt == "rename" {
				n := 0
				rename = func(a, b string) error {
					if n++; n == 6 { // the pending file, the last write
						return errors.New("injected")
					}
					return os.Rename(a, b)
				}
			} else {
				removeFile = func(p string) error {
					if removes++; removes == 2 {
						return errors.New("injected")
					}
					return os.Remove(p)
				}
			}
			defer func() { rename, removeFile = os.Rename, os.Remove }()
			err = Apply(Changes{Rotations: []*RotatePlan{p}, Remove: []string{machinePath(f.v, "b")},
				Pending: []PendingRemoval{{Vault: f.v, Env: "dev", Removal: Removal{MachineID: "b"}}}})
			if err == nil || !strings.Contains(err.Error(), "injected") {
				t.Fatalf("want injected failure, got %v", err)
			}
			after := snapshot(t, root)
			if len(after) != len(before) {
				t.Fatalf("file set changed: %d -> %d", len(before), len(after))
			}
			for p, b := range before {
				if after[p] != b {
					t.Fatalf("changed %s", p)
				}
			}
		})
	}
}

func TestApplyRefusesRotateAndPendingSameEnv(t *testing.T) {
	f, _ := newRevFixture(t)
	p, err := f.v.PrepareRotate("prod", f.oldKey, masterKey(t), "a")
	if err != nil {
		t.Fatal(err)
	}
	err = Apply(Changes{Rotations: []*RotatePlan{p}, Pending: []PendingRemoval{{Vault: f.v, Env: "prod", Removal: Removal{MachineID: "b"}}}})
	if err == nil {
		t.Fatal("rotating and marking the same env pending must be refused")
	}
}

// Plans of two projects of one org vault apply together; each project gets
// its own keyinfo.json.
func TestApplySeveralProjects(t *testing.T) {
	f, _ := newRevFixture(t)
	w := f.v
	w.Project = "web"
	w.WrappedKeysDir = filepath.Join(filepath.Dir(f.v.MachinesDir), "web", "wrapped_keys")
	w.SecretsDir = filepath.Join(filepath.Dir(f.v.MachinesDir), "web", "secrets")
	webKey := masterKey(t)
	if err := w.WrapAll([]*types.MachineInfo{f.a.m, f.b.m}, "prod", webKey, "a"); err != nil {
		t.Fatal(err)
	}
	p1, err := f.v.PrepareRevoke("prod", f.oldKey, masterKey(t), "a", []string{"b"})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := w.PrepareRevoke("prod", webKey, masterKey(t), "a", []string{"b"})
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(Changes{Rotations: []*RotatePlan{p1, p2}, Remove: []string{machinePath(f.v, "b")}}); err != nil {
		t.Fatal(err)
	}
	for _, v := range []Vault{f.v, w} {
		var ki types.KeyInfo
		json.Unmarshal(mustRead(t, v.KeyInfoPath()), &ki)
		if ki.Version != 2 || exists(wrapPath(v, "prod", "b")) {
			t.Fatalf("%s: keyinfo %+v", v.Project, ki)
		}
	}
	other := Vault{MachinesDir: t.TempDir(), WrappedKeysDir: w.WrappedKeysDir, SecretsDir: w.SecretsDir, Project: "web"}
	p3, _ := f.v.PrepareRotate("prod", mustUnwrap(t, f), masterKey(t), "a")
	p4 := &RotatePlan{v: other, env: "x"}
	if err := Apply(Changes{Rotations: []*RotatePlan{p3, p4}}); err == nil {
		t.Fatal("plans of different machines dirs must be refused")
	}
}

func mustUnwrap(t *testing.T, f *rotFixture) []byte {
	t.Helper()
	k, err := f.v.Unwrap("prod", "a", f.a.ck, f.a.pq)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestManaged(t *testing.T) {
	v := newOrgVault(t, "app")
	b := rsaMachine(t, "b", false)
	saveMachine(t, v, b.m)
	if m, err := v.Managed(); err != nil || m {
		t.Fatalf("plain v1 vault managed=%v %v", m, err)
	}
	if err := model.SavePolicy(filepath.Dir(v.MachinesDir), model.Policy{MinScheme: "v1"}); err != nil {
		t.Fatal(err)
	}
	if m, _ := v.Managed(); !m {
		t.Fatal("policy file not recognised")
	}
	v2 := newOrgVault(t, "app")
	a := rsaMachine(t, "a", true)
	saveMachine(t, v2, a.m)
	if m, _ := v2.Managed(); !m {
		t.Fatal("pq machine not recognised")
	}
	v3 := newOrgVault(t, "app")
	EnsureMarker(v3.MachinesDir)
	if m, _ := v3.Managed(); !m {
		t.Fatal("marker not recognised")
	}
}

// Upstream nvolt (e568f75) only lists machines/*, secrets/<env>/* and
// wrapped_keys/<env>/* (vault.ListFiles / ListDirs) and reads
// wrapped_keys/<env>/<machine>.json by name. The pending file lives in none
// of those directories, so upstream never sees it.
func TestPendingFileInvisibleToUpstream(t *testing.T) {
	for _, v := range []Vault{newOrgVault(t, "app"), newProjectVault(t)} {
		p := v.PendingPath()
		if filepath.Base(p) != ".rotation-pending.json" || filepath.Dir(p) != filepath.Dir(v.SecretsDir) {
			t.Fatalf("pending path %s", p)
		}
		for _, d := range []string{v.MachinesDir, v.SecretsDir, v.WrappedKeysDir} {
			if strings.HasPrefix(p, d+string(filepath.Separator)) {
				t.Fatalf("%s inside %s", p, d)
			}
		}
		// org vault: upstream's displayGlobalStatus lists only directories
		// at the repo root as projects; the file is inside a project dir
		if v.Project != "" && filepath.Dir(p) == filepath.Dir(v.MachinesDir) {
			t.Fatal("pending file at the org repo root")
		}
	}
	// and our own listings ignore it
	f, _ := newRevFixture(t)
	if err := Apply(Changes{Pending: []PendingRemoval{{Vault: f.v, Env: "prod", Removal: Removal{MachineID: "zz"}}}}); err != nil {
		t.Fatal(err)
	}
	if ms, _ := f.v.ListMachines(); len(ms) != 4 {
		t.Fatalf("machines %d", len(ms))
	}
	if vers, err := f.v.WrapVersions("prod"); err != nil || len(vers) != 3 {
		t.Fatalf("wraps %v %v", vers, err)
	}
	if left, _ := f.v.RotationLeftovers(); len(left) != 0 {
		t.Fatal(left)
	}
}

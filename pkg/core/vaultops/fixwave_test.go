package vaultops

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

func newProjectVault(t *testing.T) Vault {
	t.Helper()
	base := filepath.Join(t.TempDir(), ".nvolt")
	v := Vault{
		MachinesDir:    filepath.Join(base, "machines"),
		WrappedKeysDir: filepath.Join(base, "wrapped_keys"),
		SecretsDir:     filepath.Join(base, "secrets"),
	}
	if err := os.MkdirAll(v.MachinesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return v
}

// snapshot maps every file under dir to its content.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			out[p] = string(b)
		}
		return nil
	})
	return out
}

func TestEnsureMarkerLayouts(t *testing.T) {
	for _, tc := range []struct {
		v       Vault
		project bool
	}{{newOrgVault(t, "proj"), false}, {newProjectVault(t), true}} {
		if err := EnsureMarker(tc.v.MachinesDir); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(markerPath(tc.v))
		if err != nil || !bytes.Equal(b, model.MarkerContent(tc.project)) {
			t.Fatalf("project=%v: marker content wrong (%v)", tc.project, err)
		}
		// The marker id resolves, from any env, back to the marker itself.
		var m types.MachineInfo
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		if got := tc.v.wrapPath("any-env", m.ID); got != markerPath(tc.v) {
			t.Fatalf("project=%v: marker id resolves to %s", tc.project, got)
		}
		// idempotent, never rewrites
		os.WriteFile(markerPath(tc.v), []byte("x"), 0o644)
		if err := EnsureMarker(tc.v.MachinesDir); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(markerPath(tc.v)); string(b) != "x" {
			t.Fatal("EnsureMarker rewrote an existing marker")
		}
	}
}

func TestAddMachine(t *testing.T) {
	v := newOrgVault(t, "proj")
	r := rsaMachine(t, "r1", false)
	if err := v.AddMachine(r.m); err != nil {
		t.Fatal(err)
	}
	if exists(markerPath(v)) {
		t.Fatal("plain RSA machine must not create the marker")
	}
	if err := v.AddMachine(r.m); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("want refusal of existing machine, got %v", err)
	}
	for _, f := range []*fixture{rsaMachine(t, "r2", true), p256Machine(t, "e1", false)} {
		os.Remove(markerPath(v))
		if err := v.AddMachine(f.m); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(markerPath(v)); err != nil || !bytes.Equal(b, model.MarkerContent(false)) {
			t.Fatalf("%s: marker not written (%v)", f.m.ID, err)
		}
	}
	ms, err := v.ListMachines()
	if err != nil || len(ms) != 3 {
		t.Fatalf("ListMachines: %d %v", len(ms), err)
	}
	for _, bad := range []string{"", "../x", `a\b`, ".", ".."} {
		if err := v.AddMachine(&types.MachineInfo{ID: bad}); err == nil {
			t.Fatalf("id %q accepted", bad)
		}
	}
	if err := v.AddMachine(&types.MachineInfo{ID: "!requires-nvolt-hybrid"}); err == nil {
		t.Fatal("marker name accepted as machine id")
	}
}

func TestProjectFromPaths(t *testing.T) {
	if got := ProjectFromPaths("/v/machines", "/v/proj/secrets"); got != "proj" {
		t.Fatal(got)
	}
	if got := ProjectFromPaths("/r/.nvolt/machines", "/r/.nvolt/secrets"); got != "" {
		t.Fatal(got)
	}
}

// A machine that held a v2 wrap and lost its pq block is never wrapped v1.
func TestNoDowngradeWhenPQBlockLost(t *testing.T) {
	v := newOrgVault(t, "proj")
	f := rsaMachine(t, "m1", true)
	other := rsaMachine(t, "m2", false)
	saveMachine(t, v, f.m)
	saveMachine(t, v, other.m)
	mk := masterKey(t)
	if err := v.WrapFor(f.m, "prod", mk, "m1"); err != nil {
		t.Fatal(err)
	}
	if err := v.WrapFor(other.m, "prod", mk, "m1"); err != nil {
		t.Fatal(err)
	}
	// machines/m1.json loses its pq block
	f.m.PQ = nil
	saveMachine(t, v, f.m)
	root := filepath.Dir(v.MachinesDir)
	before := snapshot(t, root)

	check := func(name string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "machine m1 previously had a v2 wrap but its pq block is missing") ||
			!strings.Contains(err.Error(), "pqvolt machine upgrade --force") || !strings.Contains(err.Error(), "machines/m1.json") {
			t.Fatalf("%s: want downgrade refusal, got %v", name, err)
		}
		if !reflect.DeepEqual(before, snapshot(t, root)) {
			t.Fatalf("%s: vault changed", name)
		}
	}
	check("CheckWrappable", v.CheckWrappable(f.m))
	check("WrapFor same env", v.WrapFor(f.m, "prod", mk, "m1"))
	check("WrapFor other env", v.WrapFor(f.m, "staging", mk, "m1"))
	_, err := v.Grant("staging", "m1", mk, "m2")
	check("Grant", err)
	check("RewrapExisting", v.RewrapExisting("prod", mk, "m2"))

	// A p256 machine that held a hybrid wrap and lost its pq block: same
	// refusal (no classical-only downgrade).
	e := p256Machine(t, "e1", true)
	saveMachine(t, v, e.m)
	if err := v.WrapFor(e.m, "prod", mk, "m2"); err != nil {
		t.Fatal(err)
	}
	e.m.PQ = nil
	saveMachine(t, v, e.m)
	if err := v.CheckWrappable(e.m); err == nil || !strings.Contains(err.Error(), "machine e1 previously had a v2 wrap") {
		t.Fatalf("p256 that lost its pq block: %v", err)
	}
	// A pq-less p256 machine without a hybrid wrap in a marker vault is a
	// legitimate classical-only machine (item 20F).
	c := p256Machine(t, "c1", false)
	saveMachine(t, v, c.m)
	if err := v.CheckWrappable(c.m); err != nil {
		t.Fatalf("classical-only p256: %v", err)
	}
}

func TestWrapVersionsAndAudit(t *testing.T) {
	v := newOrgVault(t, "proj")
	pqm := rsaMachine(t, "a-pq", true)
	old := rsaMachine(t, "b-old", false)
	saveMachine(t, v, pqm.m)
	saveMachine(t, v, old.m)
	mk := masterKey(t)

	if fs, err := v.Audit(); err != nil || len(fs) != 0 {
		t.Fatalf("empty vault: %v %v", fs, err)
	}
	if err := v.WrapFor(old.m, "prod", mk, "x"); err != nil {
		t.Fatal(err)
	}
	if err := v.WrapFor(pqm.m, "prod", mk, "x"); err != nil {
		t.Fatal(err)
	}
	// an old binary rewrote a-pq's wrap as v1 in dev
	stripped := *pqm.m
	stripped.PQ = nil
	data, err := wrapV1(&stripped, mk, "old-binary")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(v.wrapPath("dev", "a-pq"), data); err != nil {
		t.Fatal(err)
	}

	got, err := v.WrapVersions("prod")
	if err != nil || !reflect.DeepEqual(got, map[string]int{"a-pq": 2, "b-old": 1}) {
		t.Fatalf("WrapVersions(prod) = %v %v", got, err)
	}
	if got, err := v.WrapVersions("nope"); err != nil || len(got) != 0 {
		t.Fatalf("missing env: %v %v", got, err)
	}

	kinds := func(fs []Finding) []string {
		var out []string
		for _, f := range fs {
			out = append(out, f.Env+"/"+f.MachineID+"/"+string(f.Kind))
		}
		return out
	}
	fs, err := v.Audit()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/b-old/" + string(FindingMarkerWithPQLessMachine),
		"dev/a-pq/" + string(FindingV1WrapForPQMachine),
	}
	if !reflect.DeepEqual(kinds(fs), want) {
		t.Fatalf("Audit = %v, want %v", kinds(fs), want)
	}

	if err := model.SavePolicy(filepath.Dir(v.MachinesDir), model.Policy{MinScheme: "hybrid"}); err != nil {
		t.Fatal(err)
	}
	fs, err = v.Audit()
	if err != nil {
		t.Fatal(err)
	}
	want = []string{
		"dev/a-pq/" + string(FindingV1WrapForPQMachine),
		"dev/a-pq/" + string(FindingV1WrapUnderHybridPolicy),
		"prod/b-old/" + string(FindingV1WrapUnderHybridPolicy),
	}
	if !reflect.DeepEqual(kinds(fs), want) {
		t.Fatalf("Audit (hybrid) = %v, want %v", kinds(fs), want)
	}

	// an unparsable wrap is a finding, and WrapVersions errors
	os.WriteFile(v.wrapPath("dev", "junk"), []byte("{"), 0o644)
	if _, err := v.WrapVersions("dev"); err == nil {
		t.Fatal("WrapVersions accepted junk")
	}
	fs, err = v.Audit()
	if err != nil || len(fs) == 0 || fs[0].Kind != FindingUnreadableWrap || fs[0].Env != "dev" {
		t.Fatalf("Audit with junk: %v %v", fs, err)
	}
}

// In an org vault, a hybrid wrap in ANOTHER project is proof too: the
// machine lost its pq block and must not get a classical wrap here.
func TestNoDowngradeAcrossOrgProjects(t *testing.T) {
	a := newOrgVault(t, "alpha")
	root := filepath.Dir(a.MachinesDir)
	b := Vault{MachinesDir: a.MachinesDir, WrappedKeysDir: filepath.Join(root, "beta", "wrapped_keys"),
		SecretsDir: filepath.Join(root, "beta", "secrets"), Project: "beta"}
	f := rsaMachine(t, "m1", true)
	saveMachine(t, a, f.m)
	if err := a.WrapFor(f.m, "prod", masterKey(t), "m1"); err != nil {
		t.Fatal(err)
	}
	f.m.PQ = nil
	saveMachine(t, a, f.m)
	if err := b.CheckWrappable(f.m); err == nil || !strings.Contains(err.Error(), "previously had a v2 wrap") {
		t.Fatalf("hybrid wrap in project alpha not seen from beta: %v", err)
	}
}

// A Secure Enclave machine always has its ML-KEM key (machine init): without
// a pq block it is a downgrade, refused even with no hybrid wrap anywhere,
// and Audit reports its classical wrap like a pq machine's.
func TestSecureEnclaveRequiresPQ(t *testing.T) {
	v := newProjectVault(t)
	e := p256Machine(t, "se1", false)
	e.m.KeySource = &types.KeySource{Source: types.KeySourceSecureEnclave, PQSealer: "keychain"}
	saveMachine(t, v, e.m)
	err := v.CheckWrappable(e.m)
	if err == nil || !strings.Contains(err.Error(), "Secure Enclave") {
		t.Fatalf("pq-less Secure Enclave machine accepted: %v", err)
	}
	// A classical wrap written for it (old binary) is an audit finding.
	other := p256Machine(t, "c1", false)
	saveMachine(t, v, other.m)
	if err := v.WrapFor(other.m, "prod", masterKey(t), "c1"); err != nil {
		t.Fatal(err)
	}
	src, _ := os.ReadFile(wrapPath(v, "prod", "c1"))
	if err := os.WriteFile(wrapPath(v, "prod", "se1"), src, 0o644); err != nil {
		t.Fatal(err)
	}
	fs, err := v.Audit()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range fs {
		if f.MachineID == "se1" && f.Kind == FindingClassicalWrapForPQMachine {
			found = true
		}
	}
	if !found {
		t.Fatalf("no finding for the Secure Enclave machine's classical wrap: %+v", fs)
	}
}

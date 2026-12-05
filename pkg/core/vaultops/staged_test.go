package vaultops

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/types"
)

// rc2 item 25 C: WrapAll (and so RewrapExisting and the CLI's
// WrapMasterKeyForMachines) stages every new wrap before renaming any; an I/O
// error midway leaves the old set of wrap files intact.

type stagedFixture struct {
	v     Vault
	ms    []*fixture
	oldMK []byte
	root  string
}

// newStagedFixture: three machines with v1 wraps of oldMK in prod, plus a
// pq machine without access, so a WrapAll over all four needs the marker.
func newStagedFixture(t *testing.T) *stagedFixture {
	t.Helper()
	v := newOrgVault(t, "proj")
	f := &stagedFixture{v: v, oldMK: masterKey(t), root: filepath.Dir(v.MachinesDir)}
	for _, id := range []string{"a", "b", "c"} {
		m := rsaMachine(t, id, false)
		saveMachine(t, v, m.m)
		if err := v.WrapFor(m.m, "prod", f.oldMK, "a"); err != nil {
			t.Fatal(err)
		}
		f.ms = append(f.ms, m)
	}
	pq := rsaMachine(t, "d", true)
	saveMachine(t, v, pq.m)
	f.ms = append(f.ms, pq)
	if exists(markerPath(v)) {
		t.Fatal("marker before the test")
	}
	return f
}

func (f *stagedFixture) wrapAll(t *testing.T, mk []byte) error {
	t.Helper()
	var infos []*types.MachineInfo
	for _, x := range f.ms {
		infos = append(infos, x.m)
	}
	return f.v.WrapAll(infos, "prod", mk, "a")
}

// requireOldSet: the three old wraps open to oldMK, d has none, no marker,
// no staged leftovers, and the file set equals before.
func (f *stagedFixture) requireOldSet(t *testing.T, before map[string]string) {
	t.Helper()
	for _, m := range f.ms[:3] {
		got, err := f.v.Unwrap("prod", m.m.ID, m.ck, nil)
		if err != nil || !bytes.Equal(got, f.oldMK) {
			t.Fatalf("%s: old wrap not intact: %v", m.m.ID, err)
		}
	}
	if exists(wrapPath(f.v, "prod", "d")) {
		t.Fatal("new wrap for d written")
	}
	if exists(markerPath(f.v)) {
		t.Fatal("marker written by a failed WrapAll")
	}
	if left, err := f.v.RotationLeftovers(); err != nil || len(left) != 0 {
		t.Fatalf("leftovers %v %v", left, err)
	}
	after := snapshot(t, f.root)
	if len(after) != len(before) {
		t.Fatalf("file set changed: %d -> %d", len(before), len(after))
	}
	for p, b := range before {
		if after[p] != b {
			t.Fatalf("changed %s", p)
		}
	}
}

func TestWrapAllStagedSuccess(t *testing.T) {
	f := newStagedFixture(t)
	mk := masterKey(t)
	if err := f.wrapAll(t, mk); err != nil {
		t.Fatal(err)
	}
	for _, m := range f.ms {
		got, err := f.v.Unwrap("prod", m.m.ID, m.ck, m.pq)
		if err != nil || !bytes.Equal(got, mk) {
			t.Fatalf("%s: %v", m.m.ID, err)
		}
	}
	if !exists(markerPath(f.v)) {
		t.Fatal("marker missing")
	}
	if left, _ := f.v.RotationLeftovers(); len(left) != 0 {
		t.Fatalf("leftovers %v", left)
	}
}

// Phase 1 (staging) fails at the third file: nothing is renamed.
func TestWrapAllStageFailureChangesNothing(t *testing.T) {
	f := newStagedFixture(t)
	block := wrapPath(f.v, "prod", "c") + rotateTmpSuffix
	if err := os.MkdirAll(block, 0o755); err != nil { // the temp file cannot be created
		t.Fatal(err)
	}
	before := snapshot(t, f.root)
	err := f.wrapAll(t, masterKey(t))
	if err == nil || !strings.Contains(err.Error(), "nothing changed") {
		t.Fatalf("want staging failure, got %v", err)
	}
	_ = os.Remove(block) // the cleanup of the staged files may already have removed it
	f.requireOldSet(t, before)
}

// Phase 2 (renames) fails midway: the renamed files are restored.
func TestWrapAllRenameFailureRestoresOldSet(t *testing.T) {
	for _, failAt := range []int{1, 2, 3, 4, 5} { // 1 = marker, 2-4 = a,b,c, 5 = d
		t.Run(fmt.Sprintf("rename-%d", failAt), func(t *testing.T) {
			f := newStagedFixture(t)
			before := snapshot(t, f.root)
			n := 0
			rename = func(a, b string) error {
				if strings.HasSuffix(a, rotateTmpSuffix) {
					if n++; n == failAt {
						return errors.New("injected I/O error")
					}
				}
				return os.Rename(a, b)
			}
			defer func() { rename = os.Rename }()
			err := f.wrapAll(t, masterKey(t))
			if err == nil || !strings.Contains(err.Error(), "injected I/O error") || !strings.Contains(err.Error(), "old files restored") {
				t.Fatalf("want injected failure, got %v", err)
			}
			f.requireOldSet(t, before)
		})
	}
}

// RewrapExisting goes through the same staged path.
func TestRewrapExistingStaged(t *testing.T) {
	f := newStagedFixture(t)
	before := snapshot(t, f.root)
	n := 0
	rename = func(a, b string) error {
		if n++; n == 2 {
			return errors.New("injected I/O error")
		}
		return os.Rename(a, b)
	}
	defer func() { rename = os.Rename }()
	if err := f.v.RewrapExisting("prod", masterKey(t), "a"); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("want injected failure, got %v", err)
	}
	f.requireOldSet(t, before)
}

// Leftovers of an interrupted rotation block WrapAll: their .rotate.old
// recovery copy is never overwritten.
func TestWrapAllRefusesRotationLeftovers(t *testing.T) {
	f := newStagedFixture(t)
	old := wrapPath(f.v, "prod", "a") + rotateOldSuffix
	if err := os.WriteFile(old, []byte("recovery copy"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.wrapAll(t, masterKey(t)); err == nil || !strings.Contains(err.Error(), "interrupted key rotation") {
		t.Fatalf("want leftover refusal, got %v", err)
	}
	if b, _ := os.ReadFile(old); string(b) != "recovery copy" {
		t.Fatalf("recovery copy overwritten: %q", b)
	}
}

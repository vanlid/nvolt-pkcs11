package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/internal/vault"
	"github.com/iluxav/nvolt/pkg/core/members"
)

func (f *signedFixture) rm(noRotate bool, ids ...string) (string, error) {
	f.t.Helper()
	return withStdin(f.t, "yes\n", func() error { return runMachineRmWith(ids, noRotate, false) })
}

// removalRecord returns the one removal record of the vault.
func (f *signedFixture) removalRecord() map[string]json.RawMessage {
	f.t.Helper()
	ents, _ := os.ReadDir(f.abs(members.Dir))
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "removal-") {
			var r map[string]json.RawMessage
			readJSON(f.t, filepath.Join(f.abs(members.Dir), e.Name()), &r)
			return r
		}
	}
	f.t.Fatal("no removal record")
	return nil
}

func TestMachineRmSignedWritesRemoval(t *testing.T) {
	forBoth(t, func(t *testing.T, org bool) {
		f := newSignedFixture(t, org)
		f.seedEnv("prod", map[string]string{"A": "1"})
		f.memberOther("prod")
		// other writes a secret while it is a member, and prepares a later one
		f.as(f.other)
		f.gitPull()
		if out, err := f.push("prod", "OTHERS=early"); err != nil {
			t.Fatalf("other push: %v\n%s", err, out)
		}
		lateMK := func() []byte {
			ck, pq := loadKeysForTest(t)
			mk, err := f.open().Unwrap("prod", f.other.mi.ID, ck, pq)
			if err != nil {
				t.Fatal(err)
			}
			return mk
		}()
		late, err := f.open().PutSecret("prod", "LATE", "late", lateMK, homeSigner(t, f.other))
		if err != nil {
			t.Fatal(err)
		}
		lateRel, _ := filepath.Rel(f.root(), late.Path)
		f.as(f.laptop)
		out, err := f.rm(true, f.other.mi.ID) // --no-rotate keeps other's signature on OTHERS
		if err != nil {
			t.Fatalf("rm: %v\n%s", err, out)
		}
		f.gitPull()
		rec := f.removalRecord()
		if !strings.Contains(string(rec["access"]), f.plp("prod")) {
			t.Fatalf("removal access: %s", rec["access"])
		}
		if !strings.Contains(string(rec["keep"]), f.plp("secrets/prod/OTHERS.enc.json")) {
			t.Fatalf("removal keep lacks the earlier secret: %s", rec["keep"])
		}
		if vault.FileExists(f.abs("machines/" + f.other.mi.ID + ".json")) {
			t.Fatal("machine file not deleted")
		}
		out, err = f.pullOut("prod")
		if err != nil || !strings.Contains(out, "OTHERS='early'") {
			t.Fatalf("earlier secret of the removed machine: %v\n%s", err, out)
		}
		// the removed machine's later write is refused
		if err := os.WriteFile(filepath.Join(f.root(), lateRel), late.Data, 0o644); err != nil {
			t.Fatal(err)
		}
		f.gitCommitPush("late write of the removed machine")
		if _, err := f.pullOut("prod"); err == nil || !strings.Contains(err.Error(), "LATE") {
			t.Fatalf("later secret of the removed machine accepted: %v", err)
		}
	})
}

func TestMachineRmSignedRotates(t *testing.T) {
	f := newSignedFixture(t, true)
	f.seedEnv("prod", map[string]string{"A": "1"})
	f.memberOther("prod")
	out, err := f.rm(false, f.other.mi.ID)
	if err != nil {
		t.Fatalf("rm: %v\n%s", err, out)
	}
	if vault.FileExists(f.abs(f.plp("wrapped_keys/prod/" + f.other.mi.ID + ".json"))) {
		t.Fatal("wrap of the removed machine kept")
	}
	var ki map[string]any
	readJSON(t, f.abs(f.plp("keyinfo/prod.json")), &ki)
	if ki["prev"] == nil {
		t.Fatal("not rotated")
	}
	if msg := gitRun(t, f.bare, "log", "-1", "--format=%s"); !strings.HasPrefix(msg, "Remove machine "+f.other.mi.ID+" (removal ") {
		t.Fatalf("commit message %q", msg)
	}
	f.assertClean()
}

func TestMachineRmNoRotateSignedPending(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"A": "1"})
	f.memberOther("prod")
	out, err := f.rm(true, f.other.mi.ID)
	if err != nil {
		t.Fatalf("rm --no-rotate: %v\n%s", err, out)
	}
	es, err := f.open().RotationPending("prod")
	if err != nil || len(es) != 1 || es[0].MachineID != f.other.mi.ID {
		t.Fatalf("rotation-pending: %+v, %v", es, err)
	}
	if !strings.Contains(out, "Key rotation pending") {
		t.Fatalf("output:\n%s", out)
	}
	f.assertClean()
	// a rotation clears it
	if out, err := rotate(t, "", "prod", false); err != nil {
		t.Fatalf("rotate: %v\n%s", err, out)
	}
	if vault.FileExists(f.abs("rotation-pending/prod.json")) {
		t.Fatal("rotation did not clear rotation-pending")
	}
}

func TestMachineRmNoRotateOneUnseal(t *testing.T) {
	f := newSignedFixture(t, false)
	f.seedEnv("prod", map[string]string{"A": "1"})
	f.seedEnv("staging", map[string]string{"B": "2"})
	f.memberOther("prod")
	if out, err := f.grant("", f.other.mi.ID, "staging", true, false); err != nil {
		t.Fatalf("grant staging: %v\n%s", err, out)
	}
	n := countUnseals(t)
	if out, err := f.rm(true, f.other.mi.ID); err != nil {
		t.Fatalf("rm: %v\n%s", err, out)
	}
	if *n != 1 {
		t.Fatalf("machine rm --no-rotate unsealed %d times, want 1", *n)
	}
}

func TestMachineRmUnsignedUnchanged(t *testing.T) {
	f := newLocalUpgradeFixture(t)
	out, err := withStdin(t, "yes\n", func() error { return runMachineRmWith([]string{f.other.ID}, false, false) })
	if err != nil {
		t.Fatalf("rm: %v\n%s", err, out)
	}
	if vault.FileExists(filepath.Join(filepath.Dir(f.paths.Machines), members.Dir)) {
		t.Fatal("unsigned rm wrote members/")
	}
	hp, _ := vault.GetHomePaths()
	if _, err := os.Stat(filepath.Join(hp.Root, "trust")); !os.IsNotExist(err) {
		t.Fatal("trust store written for an unsigned vault")
	}
}

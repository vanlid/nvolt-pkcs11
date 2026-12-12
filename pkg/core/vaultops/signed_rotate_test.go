package vaultops

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
)

// addMemberWithWrap vouches and grants a new machine C in prod.
func addMemberWithWrap(t *testing.T, f *signedFix) *sMach {
	t.Helper()
	c := signedMachine(t, "mach-c", "p256")
	f.write("machines/"+c.m.ID+".json", c.machineFile(t, f.id))
	ws, _, err := f.open().Grant("prod", c.m.ID, f.mk, f.a.signer(), approvedCode(t, c.m))
	if err != nil {
		t.Fatal(err)
	}
	apply(t, ws...)
	return c
}

func TestSignedRotateHandover(t *testing.T) {
	for _, layout := range layouts() {
		t.Run(layout, func(t *testing.T) {
			f := newSignedFixture(t, layout)
			c := addMemberWithWrap(t, f)
			// C is removed without rotation: its wrap (k1) stays behind.
			f.addRecord(&members.Removal{Member: c.member()}, f.a)
			s := f.open()
			k2 := masterKey(t)
			p, err := s.PrepareRotate("prod", f.mk, k2, f.a.signer())
			if err != nil {
				t.Fatal(err)
			}
			if p.Secrets() != 1 || len(p.Machines()) != 2 || len(p.Stale()) != 1 || p.Stale()[0] != c.m.ID {
				t.Fatalf("secrets %d machines %v stale %v", p.Secrets(), p.Machines(), p.Stale())
			}
			if err := ApplyRotations(p); err != nil {
				t.Fatal(err)
			}
			if exists(filepath.Join(filepath.Dir(f.v.SecretsDir), KeyInfoFileName)) {
				t.Fatal("legacy keyinfo.json written in a signed vault")
			}
			s = f.open()
			es, err := s.EnvState("prod")
			if err != nil {
				t.Fatal(err)
			}
			id2, _ := sign.MasterKeyID(k2)
			if es.KeyID != id2 || len(f.tr.Envs[s.Label("prod")]) != 2 {
				t.Fatalf("keyinfo %s chain %v", es.KeyID, f.tr.Envs)
			}
			if err := s.VerifyFile(s.keyInfoPath("prod")); err != nil {
				t.Fatal(err)
			}
			if v, err := s.RevealSecret("prod", "API_KEY", k2); err != nil || v != "s3cret" {
				t.Fatal(v, err)
			}
			for _, m := range []*sMach{f.a, f.b} {
				if mk, err := s.Unwrap("prod", m.m.ID, m.ck, m.pq); err != nil || !bytes.Equal(mk, k2) {
					t.Fatalf("%s: %v", m.m.ID, err)
				}
			}
			if _, err := s.Unwrap("prod", c.m.ID, c.ck, c.pq); !errors.Is(err, ErrStaleKey) {
				t.Fatalf("stale wrap used: %v", err)
			}
		})
	}
}

func TestRotateRefusesSwappedKey(t *testing.T) {
	f := newSignedFixture(t, "org")
	evil := p256Machine(t, "evil", true)
	f.editJSON("machines/"+f.b.m.ID+".json", func(m map[string]any) { m["pq"] = evil.m.PQ })
	before := snapshot(t, f.root())
	if _, err := f.open().PrepareRotate("prod", f.mk, masterKey(t), f.a.signer()); err == nil || !errors.Is(err, ErrUnverified) {
		t.Fatalf("got %v", err)
	}
	if after := snapshot(t, f.root()); len(after) != len(before) {
		t.Fatal("files written")
	}
}

func TestSignedRevokeDeletesWrapAndPending(t *testing.T) {
	f := newSignedFixture(t, "org")
	s := f.open()
	pw, err := s.PendingWrite("prod", f.mk, f.a.signer(), []model.PendingEntry{{MachineID: "old", RemovedAt: time.Now().UTC().Truncate(time.Second), RemovedBy: f.a.m.ID}})
	if err != nil {
		t.Fatal(err)
	}
	apply(t, pw)
	s = f.open()
	if _, err := s.PrepareRevoke("prod", f.mk, masterKey(t), f.a.signer(), []string{f.a.m.ID}); err == nil {
		t.Fatal("self revoke")
	}
	k2 := masterKey(t)
	p, err := s.PrepareRevoke("prod", f.mk, k2, f.a.signer(), []string{f.b.m.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Revoked()) != 1 || p.Revoked()[0] != f.b.m.ID || len(p.Machines()) != 1 {
		t.Fatal(p.Revoked(), p.Machines())
	}
	if err := ApplyRotations(p); err != nil {
		t.Fatal(err)
	}
	if exists(s.wrapPath("prod", f.b.m.ID)) || exists(s.pendingPath("prod")) {
		t.Fatal("wrap or pending left")
	}
	if got, err := f.open().RotationPending("prod"); err != nil || got != nil {
		t.Fatal(got, err)
	}
	if mk, err := f.open().Unwrap("prod", f.a.m.ID, f.a.ck, f.a.pq); err != nil || !bytes.Equal(mk, k2) {
		t.Fatal(err)
	}
}

func TestSignedPendingWrite(t *testing.T) {
	f := newSignedFixture(t, "project")
	s := f.open()
	e1 := model.PendingEntry{MachineID: "m1", RemovedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), RemovedBy: f.a.m.ID}
	w, err := s.PendingWrite("prod", f.mk, f.a.signer(), []model.PendingEntry{e1})
	if err != nil {
		t.Fatal(err)
	}
	apply(t, w)
	e2 := e1
	e2.MachineID = "m2"
	w, err = f.open().PendingWrite("prod", f.mk, f.b.signer(), []model.PendingEntry{e2})
	if err != nil {
		t.Fatal(err)
	}
	apply(t, w)
	got, err := f.open().RotationPending("prod")
	if err != nil || len(got) != 2 || got[0].MachineID != "m1" || got[1].MachineID != "m2" {
		t.Fatal(got, err)
	}
	if _, err := f.open().PendingWrite("prod", masterKey(t), f.a.signer(), nil); err == nil {
		t.Fatal("pending with another key")
	}
}

// The unsigned rotation path is unchanged: keyinfo.json, no keyinfo/ dir.
func TestUnsignedRotateUnchanged(t *testing.T) {
	v := newOrgVault(t, "app")
	a := p256Machine(t, "a", true)
	saveMachine(t, v, a.m)
	k1, k2 := masterKey(t), masterKey(t)
	if err := v.WrapFor(a.m, "prod", k1, "a"); err != nil {
		t.Fatal(err)
	}
	if err := v.Rotate("prod", k1, k2, "a"); err != nil {
		t.Fatal(err)
	}
	if IsSigned(v) || !exists(v.KeyInfoPath()) || exists(filepath.Join(filepath.Dir(v.SecretsDir), model.KeyInfoDir)) {
		t.Fatal("unsigned rotation changed")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(v.MachinesDir), members.Dir)); !os.IsNotExist(err) {
		t.Fatal("members/ in an unsigned vault")
	}
}

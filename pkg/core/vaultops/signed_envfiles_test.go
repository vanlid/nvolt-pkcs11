package vaultops

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/trust"
)

func TestKeyInfoCreateVerifies(t *testing.T) {
	for _, layout := range layouts() {
		t.Run(layout, func(t *testing.T) {
			f := newSignedFixture(t, layout)
			s := f.open()
			es, err := s.EnvState("prod")
			if err != nil {
				t.Fatal(err)
			}
			id, _ := sign.MasterKeyID(f.mk)
			ek, _ := sign.EnvKeyFromMaster(f.mk)
			if es.KeyID != id || !es.Public.Equal(ek.Public()) || len(es.Older) != 0 || es.Label != s.Label("prod") {
				t.Fatalf("%+v", es)
			}
			if got := f.tr.Envs[es.Label]; len(got) != 1 || got[0] != ek.Public().Fingerprint() {
				t.Fatalf("trust chain %v", got)
			}
			if _, err := s.EnvState("staging"); err == nil {
				t.Fatal("missing env")
			}
		})
	}
}

// rotateKeyInfo writes a rotated keyinfo (k1 → k2) for prod.
func rotateKeyInfo(t *testing.T, f *signedFix, s *Signed, newMK []byte) {
	t.Helper()
	es, err := s.EnvState("prod")
	if err != nil {
		t.Fatal(err)
	}
	lp := f.lp("keyinfo/prod.json")
	ki, err := BuildKeyInfo(f.v.Project, "prod", newMK, es.Info, f.mk, f.a.signer(), f.id, lp)
	if err != nil {
		t.Fatal(err)
	}
	f.write(lp, ki)
}

func TestKeyInfoRotationNeedsPrevSig(t *testing.T) {
	f := newSignedFixture(t, "org")
	s := f.open()
	k2 := masterKey(t)
	rotateKeyInfo(t, f, s, k2)
	es, err := f.open().EnvState("prod")
	if err != nil {
		t.Fatal(err)
	}
	id1, _ := sign.MasterKeyID(f.mk)
	if _, ok := es.Older[id1]; !ok || len(f.tr.Envs["app/prod"]) != 2 {
		t.Fatalf("older %v chain %v", es.Older, f.tr.Envs)
	}
	lp := f.lp("keyinfo/prod.json")
	good := f.read(lp)
	// Missing handover signature.
	f.editJSON(lp, func(m map[string]any) { delete(m, "prev_env_sig") })
	if _, err := f.open().EnvState("prod"); !errors.Is(err, ErrUnverified) || !strings.Contains(err.Error(), "without a handover") {
		t.Fatalf("got %v", err)
	}
	// Forged handover: signed by a key that is not the previous one.
	f.write(lp, good)
	f.editJSON(lp, func(m map[string]any) { m["prev_env_sig"] = m["env_sig"] })
	if _, err := f.open().EnvState("prod"); !errors.Is(err, ErrUnverified) {
		t.Fatalf("got %v", err)
	}
}

func TestKeyInfoPathBinding(t *testing.T) {
	f := newSignedFixture(t, "org")
	f.write(f.lp("keyinfo/staging.json"), f.read(f.lp("keyinfo/prod.json")))
	_, err := f.open().EnvState("staging")
	if !errors.Is(err, ErrUnverified) {
		t.Fatalf("got %v", err)
	}
	// A project vault's keyinfo copied into an org project fails too.
	p := newSignedFixture(t, "project")
	o := newSignedFixture(t, "org")
	o.write(o.lp("keyinfo/prod.json"), p.read("keyinfo/prod.json"))
	if _, err := o.open().EnvState("prod"); !errors.Is(err, ErrUnverified) {
		t.Fatalf("got %v", err)
	}
}

func TestMemberWithoutAccessCannotReplaceEnv(t *testing.T) {
	f := newSignedFixture(t, "org")
	s := f.open()
	if _, err := s.EnvState("prod"); err != nil { // this machine knows prod's key
		t.Fatal(err)
	}
	// B (a member without prod's master key) signs a new keyinfo with a fresh key.
	lp := f.lp("keyinfo/prod.json")
	evil, err := BuildKeyInfo("app", "prod", masterKey(t), nil, nil, f.b.signer(), f.id, lp)
	if err != nil {
		t.Fatal(err)
	}
	f.write(lp, evil)
	_, err = f.open().EnvState("prod")
	if !errors.Is(err, ErrEnvFork) || err.Error() != "signed vault: environment app/prod changed its key without a handover from the previous key" {
		t.Fatalf("got %v", err)
	}
	// A fresh clone (empty trust) cannot tell: first-contact limit.
	tr := trust.New("x")
	tr.Pin(f.id)
	s2, err := OpenSigned(f.v, tr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.EnvState("prod"); err != nil {
		t.Fatalf("first contact: %v", err)
	}
}

func TestEnvChainOlderBranchAccepted(t *testing.T) {
	f := newSignedFixture(t, "project")
	s := f.open()
	old := f.read("keyinfo/prod.json")
	rotateKeyInfo(t, f, s, masterKey(t))
	if _, err := f.open().EnvState("prod"); err != nil {
		t.Fatal(err)
	}
	// Switch back to the older branch: accepted, memory keeps the newer chain.
	f.write("keyinfo/prod.json", old)
	es, err := f.open().EnvState("prod")
	if err != nil {
		t.Fatal(err)
	}
	if id, _ := sign.MasterKeyID(f.mk); es.KeyID != id || len(f.tr.Envs["prod"]) != 2 {
		t.Fatal("older branch")
	}
}

func TestPendingVerifies(t *testing.T) {
	f := newSignedFixture(t, "org")
	s := f.open()
	if got, err := s.RotationPending("prod"); err != nil || got != nil {
		t.Fatal(got, err)
	}
	e := model.PendingEntry{MachineID: "old", RemovedAt: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), RemovedBy: f.a.m.ID}
	data, err := s.buildPending("prod", f.mk, f.a.signer(), []model.PendingEntry{e})
	if err != nil {
		t.Fatal(err)
	}
	f.write(f.lp("rotation-pending/prod.json"), data)
	got, err := f.open().RotationPending("prod")
	if err != nil || len(got) != 1 || got[0].MachineID != "old" {
		t.Fatal(got, err)
	}
	// Signed with another env key: refused.
	bad, _ := s.buildPending("prod", masterKey(t), f.a.signer(), []model.PendingEntry{e})
	f.write(f.lp("rotation-pending/prod.json"), bad)
	if _, err := f.open().RotationPending("prod"); err == nil || err.Error() != "signed vault: app/rotation-pending/prod.json: environment signature missing or wrong for app/prod" {
		t.Fatalf("got %v", err)
	}
}

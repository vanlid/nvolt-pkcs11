package vaultops

import (
	"bytes"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/trust"
)

func initVault(t *testing.T, layout string) (Vault, *sMach, string) {
	t.Helper()
	var v Vault
	if layout == members.LayoutProject {
		v = newProjectVault(t)
	} else {
		v = newOrgVault(t, "app")
	}
	a := signedMachine(t, "mach-a", "p256")
	id, ch, err := InitSigned(v, layout, a.m, a.signer())
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(ch); err != nil {
		t.Fatal(err)
	}
	return v, a, id
}

func TestInitSignedOrgAndProject(t *testing.T) {
	for _, layout := range layouts() {
		t.Run(layout, func(t *testing.T) {
			v, a, id := initVault(t, layout)
			if sign.CheckVaultID(id) != nil || !IsSigned(v) {
				t.Fatal("not signed")
			}
			tr := trust.New("l")
			tr.Pin(id)
			s, err := OpenSigned(v, tr)
			if err != nil {
				t.Fatal(err)
			}
			if s.State.StatusOf(a.m.ID) != members.StatusMember || s.State.Layout != layout {
				t.Fatal("first machine not a member")
			}
			files, err := s.allFiles()
			if err != nil || len(files) != 5 {
				t.Fatal(files, err)
			}
			for _, f := range files {
				if err := s.VerifyFile(f); err != nil {
					t.Fatal(err)
				}
			}
			// The first environment and secret work on top of it.
			mk := masterKey(t)
			ws, err := s.CreateEnv("prod", mk, a.signer(), nil)
			if err != nil {
				t.Fatal(err)
			}
			apply(t, ws...)
			s, _ = OpenSigned(v, tr)
			got, err := s.Unwrap("prod", a.m.ID, a.ck, a.pq)
			if err != nil || !bytes.Equal(got, mk) {
				t.Fatal(err)
			}
		})
	}
}

func TestInitWipesRoot(t *testing.T) {
	var captured *sign.PrivateKey
	initRootHook = func(k *sign.PrivateKey) { captured = k }
	defer func() { initRootHook = nil }()
	initVault(t, members.LayoutOrg)
	if captured == nil {
		t.Fatal("hook not called")
	}
	if _, err := captured.Sign([]byte("x")); err == nil || err.Error() != "sign: key wiped" {
		t.Fatalf("root key not wiped: %v", err)
	}
}

func TestInitRefusesExistingVault(t *testing.T) {
	v, _, _ := initVault(t, members.LayoutProject)
	b := signedMachine(t, "mach-b", "p256")
	want := "init: vault already has machines; use 'pqvolt vault policy --signed' to switch it"
	if _, _, err := InitSigned(v, members.LayoutProject, b.m, b.signer()); err == nil || err.Error() != want {
		t.Fatalf("got %v", err)
	}
	u := newOrgVault(t, "app")
	saveMachine(t, u, p256Machine(t, "old", true).m)
	if _, _, err := InitSigned(u, members.LayoutOrg, b.m, b.signer()); err == nil || err.Error() != want {
		t.Fatalf("got %v", err)
	}
	// Wrong signer, missing signing block, reserved project.
	w := newOrgVault(t, "app")
	if _, _, err := InitSigned(w, members.LayoutOrg, b.m, signedMachine(t, "x", "p256").signer()); err == nil {
		t.Fatal("other signer accepted")
	}
	m := newOrgVault(t, "members")
	if _, _, err := InitSigned(m, members.LayoutOrg, b.m, b.signer()); err == nil || err.Error() != `invalid project "members"` {
		t.Fatalf("got %v", err)
	}
	if _, _, err := InitSigned(newProjectVault(t), members.LayoutOrg, b.m, b.signer()); err == nil {
		t.Fatal("layout mismatch accepted")
	}
}

func TestInitPolicyHybridSigned(t *testing.T) {
	v, _, _ := initVault(t, members.LayoutOrg)
	p, err := model.LoadPolicy(v.machinesParent())
	if err != nil || p.MinScheme != "hybrid" || !p.Signed {
		t.Fatal(p, err)
	}
	b := readJSONMap(t, v.machinesParent()+"/policy.json")
	if _, ok := b["sig"]; !ok {
		t.Fatal("policy not signed")
	}
	// Older binaries that read policy.json see min_scheme hybrid.
	if !strings.Contains(string(mustRead(t, v.machinesParent()+"/policy.json")), `"min_scheme": "hybrid"`) {
		t.Fatal("policy text")
	}
}

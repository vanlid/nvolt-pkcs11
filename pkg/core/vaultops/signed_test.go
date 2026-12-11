package vaultops

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/members"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/core/sign"
	"github.com/iluxav/nvolt/pkg/core/signedfile"
	"github.com/iluxav/nvolt/pkg/core/trust"
	"github.com/iluxav/nvolt/pkg/types"
)

func TestOpenSignedNotPinned(t *testing.T) {
	f := newSignedFixture(t, "org")
	_, err := OpenSigned(f.v, trust.New("l"))
	var np *NotPinnedError
	if !errors.As(err, &np) || !errors.Is(err, ErrNotPinned) || errors.Is(err, ErrUnverified) {
		t.Fatalf("got %v", err)
	}
	if np.VaultID != f.id || err.Error() != "signed vault: not trusted yet: confirm vault ID "+sign.ShortVaultID(f.id) {
		t.Fatal(err)
	}
	if len(np.Members) != 2 || np.Members[0].MachineID != f.a.m.ID || np.Members[1].MachineID != f.b.m.ID {
		t.Fatalf("%+v", np.Members)
	}
}

func TestOpenSignedWrongID(t *testing.T) {
	f := newSignedFixture(t, "org")
	tr := trust.New("l")
	other, _ := sign.NewKeyFromSeed(make([]byte, 32))
	tr.Pin(sign.VaultID(other.Public()))
	if _, err := OpenSigned(f.v, tr); !errors.Is(err, ErrVaultIDMismatch) {
		t.Fatalf("got %v", err)
	}
	// Reserved project names are refused in a signed org vault.
	v := f.v
	v.Project = "members"
	v.SecretsDir = filepath.Join(f.root(), "members", "secrets")
	if _, err := OpenSigned(v, f.tr); err == nil || err.Error() != `invalid project "members"` {
		t.Fatalf("got %v", err)
	}
}

func TestDowngradeRefused(t *testing.T) {
	f := newSignedFixture(t, "org")
	f.tr.Location = "remote:github.com/acme/vault"
	if !IsSigned(f.v) || CheckNotDowngraded(f.v, f.tr) != nil {
		t.Fatal("signed vault")
	}
	// Deleting the marker alone keeps the vault signed.
	os.Remove(f.abs("machines/" + model.SignedMarkerFileName))
	if !IsSigned(f.v) {
		t.Fatal("marker deletion made the vault unsigned")
	}
	// Genesis deleted but marker present: refused.
	EnsureSignedMarker(f.v.MachinesDir)
	os.Remove(f.abs(members.GenesisPath))
	if _, err := OpenSigned(f.v, f.tr); err == nil || err.Error() != "signed vault: members/genesis.json missing" || !errors.Is(err, ErrUnverified) {
		t.Fatalf("got %v", err)
	}
	// Both deleted: the pinned location is not treated as unsigned.
	os.Remove(f.abs("machines/" + model.SignedMarkerFileName))
	if IsSigned(f.v) {
		t.Fatal("still signed")
	}
	err := CheckNotDowngraded(f.v, f.tr)
	want := "signed vault: remote:github.com/acme/vault was trusted as signed vault " + sign.ShortVaultID(f.id) + " but has no genesis or signed marker; refusing to treat it as unsigned"
	if !errors.Is(err, ErrDowngrade) || err.Error() != want {
		t.Fatalf("got %v", err)
	}
	// An unpinned store has nothing to protect.
	if CheckNotDowngraded(f.v, trust.New("x")) != nil {
		t.Fatal("unpinned")
	}
}

// resign replaces a file's member signature by one of another machine.
func resign(t *testing.T, f *signedFix, lp string, by *sMach) {
	t.Helper()
	out, err := signedfile.Sign(f.read(lp), signedfile.RoleMember, f.id, lp, by.m.ID, by.key)
	if err != nil {
		t.Fatal(err)
	}
	f.write(lp, out)
}

func TestVerifyFileTable(t *testing.T) {
	for _, layout := range layouts() {
		t.Run(layout, func(t *testing.T) {
			f := newSignedFixture(t, layout)
			c := signedMachine(t, "mach-c", "p256") // not a member
			f.write("machines/"+c.m.ID+".json", c.machineFile(t, f.id))
			// A record signed by a non-member.
			bad := f.addRecord(&members.Vouch{Member: c.member()}, c)
			pend, _ := f.open().buildPending("prod", f.mk, f.a.signer(), nil)
			f.write(f.lp("rotation-pending/prod.json"), pend)
			s := f.open()
			for _, lp := range []string{
				"machines/" + f.a.m.ID + ".json", "machines/" + f.b.m.ID + ".json", "machines/" + c.m.ID + ".json",
				"machines/" + model.MarkerFileName, "machines/" + model.SignedMarkerFileName,
				members.GenesisPath, "policy.json",
				f.lp("keyinfo/prod.json"), f.lp("secrets/prod/API_KEY.enc.json"), f.lp("rotation-pending/prod.json"),
				f.lp("wrapped_keys/prod/" + f.a.m.ID + ".json"), f.lp("wrapped_keys/prod/" + f.b.m.ID + ".json"),
			} {
				t.Run(lp, func(t *testing.T) {
					if err := s.VerifyFile(f.abs(lp)); err != nil {
						t.Fatal(err)
					}
				})
			}
			for _, tc := range []struct {
				lp   string
				edit func()
				want string
			}{
				{"machines/" + f.a.m.ID + ".json", func() { resign(t, f, "machines/"+f.a.m.ID+".json", f.b) },
					"signed vault: machines/" + f.a.m.ID + ".json: " + f.b.m.ID + " may not sign this file"},
				{"machines/" + model.SignedMarkerFileName, func() { f.write("machines/"+model.SignedMarkerFileName, []byte("{}")) },
					"signed vault: machines/" + model.SignedMarkerFileName + ": marker content changed"},
				{members.RecordPath(bad), func() {},
					"signed vault: " + members.RecordPath(bad) + ": signer " + c.m.ID + " is not a member"},
				{"policy.json", func() { resign(t, f, "policy.json", c) },
					"signed vault: policy.json: signer " + c.m.ID + " is not a member"},
				{f.lp("keyinfo/prod.json"), func() { resign(t, f, f.lp("keyinfo/prod.json"), c) },
					"signed vault: " + f.lp("keyinfo/prod.json") + ": signer " + c.m.ID + " is not a member"},
				{f.lp("secrets/prod/API_KEY.enc.json"), func() { resign(t, f, f.lp("secrets/prod/API_KEY.enc.json"), c) },
					"signed vault: " + f.lp("secrets/prod/API_KEY.enc.json") + ": signer " + c.m.ID + " is not a member"},
				{f.lp("rotation-pending/prod.json"), func() {
					f.editJSON(f.lp("rotation-pending/prod.json"), func(m map[string]any) { delete(m, "env_sig") })
				}, "signed vault: " + f.lp("rotation-pending/prod.json") + ": environment signature missing or wrong for " + s.Label("prod")},
				{f.lp("wrapped_keys/prod/" + f.b.m.ID + ".json"), func() {
					f.write(f.lp("wrapped_keys/prod/"+f.b.m.ID+".json"), f.read(f.lp("wrapped_keys/prod/"+f.a.m.ID+".json")))
				}, "signed vault: " + f.lp("wrapped_keys/prod/"+f.b.m.ID+".json") + ": machine_id does not match the file name"},
				{f.lp("wrapped_keys/prod/" + f.a.m.ID + ".json"), func() { resign(t, f, f.lp("wrapped_keys/prod/"+f.a.m.ID+".json"), c) },
					"signed vault: " + f.lp("wrapped_keys/prod/"+f.a.m.ID+".json") + ": signer " + c.m.ID + " is not a member"},
				{f.lp("secrets/prod/X.txt"), func() { f.write(f.lp("secrets/prod/X.txt"), []byte("{}")) },
					"signed vault: " + f.lp("secrets/prod/X.txt") + ": not a signed vault file"},
			} {
				t.Run("bad "+tc.lp, func(t *testing.T) {
					if orig, err := os.ReadFile(f.abs(tc.lp)); err == nil {
						defer f.write(tc.lp, orig)
					}
					tc.edit()
					err := f.open().VerifyFile(f.abs(tc.lp))
					if err == nil || err.Error() != tc.want || !errors.Is(err, ErrUnverified) {
						t.Fatalf("got %v\nwant %s", err, tc.want)
					}
				})
			}
		})
	}
}

func TestVerifyUnsignedFileRefused(t *testing.T) {
	f := newSignedFixture(t, "org")
	up, _ := json.MarshalIndent(types.EncryptedSecret{Version: 2, Data: "AAAA", Nonce: "AAAA"}, "", "  ")
	lp := f.lp("secrets/prod/UPSTREAM.enc.json")
	f.write(lp, up)
	err := f.open().VerifyFile(f.abs(lp))
	if err == nil || err.Error() != "signed vault: "+lp+": not signed" {
		t.Fatalf("got %v", err)
	}
	if _, err := f.open().RevealSecret("prod", "UPSTREAM", f.mk); err == nil || err.Error() != "signed vault: "+lp+": not signed" {
		t.Fatalf("got %v", err)
	}
}

func TestMachinesListsUnverified(t *testing.T) {
	f := newSignedFixture(t, "project")
	evil := p256Machine(t, "evil", true)
	saveMachine(t, f.v, evil.m)
	ms, err := f.open().Machines()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]MachineStatus{}
	for _, m := range ms {
		got[m.Info.ID] = m
	}
	if len(ms) != 3 || got[f.a.m.ID].Status != members.StatusMember || got[f.b.m.ID].Status != members.StatusMember {
		t.Fatalf("%+v", ms)
	}
	e := got["evil"]
	if e.Status != members.StatusUnknown || e.Problem != "signed vault: machines/evil.json: not signed" {
		t.Fatalf("%+v", e)
	}
}

func TestPolicyNeedsMemberSig(t *testing.T) {
	f := newSignedFixture(t, "org")
	s := f.open()
	if p, err := s.verifyPolicy(f.read("policy.json")); err != nil || !p.Signed || p.MinScheme != "hybrid" {
		t.Fatal(p, err)
	}
	// Unsigned (an older build or upstream rewrote it).
	if err := model.SavePolicy(f.root(), model.Policy{MinScheme: "v1"}); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyFile(f.abs("policy.json")); err == nil || err.Error() != "signed vault: policy.json: not signed" {
		t.Fatalf("got %v", err)
	}
	// Signed by a member but switching back: refused.
	raw, _ := json.Marshal(map[string]any{"min_scheme": "v1", "signed": false})
	out, _ := signedfile.Sign(raw, signedfile.RoleMember, f.id, "policy.json", f.a.m.ID, f.a.key)
	f.write("policy.json", out)
	if err := s.VerifyFile(f.abs("policy.json")); err == nil || !strings.Contains(err.Error(), "must keep min_scheme hybrid and signed true") {
		t.Fatalf("got %v", err)
	}
}

func TestCommitLearnsAndSaves(t *testing.T) {
	f := newSignedFixture(t, "org")
	p := filepath.Join(t.TempDir(), "trust", trust.FileName("l"))
	s := f.open()
	if err := s.Commit(p); err != nil {
		t.Fatal(err)
	}
	tr, err := trust.Load(p)
	if err != nil || tr.VaultID != f.id || tr.Machines[f.b.m.ID].SigningFP != f.b.key.Public().Fingerprint() {
		t.Fatal(tr, err)
	}
}

func TestApplySignedWrites(t *testing.T) {
	v := newOrgVault(t, "app")
	root := filepath.Dir(v.MachinesDir)
	old := filepath.Join(root, "app", "keyinfo.json")
	os.MkdirAll(filepath.Dir(old), 0o755)
	os.WriteFile(old, []byte("old"), 0o644)
	ws := []SignedWrite{
		{Path: filepath.Join(root, "members", "genesis.json"), Data: []byte("g")},
		{Path: filepath.Join(v.MachinesDir, model.SignedMarkerFileName), Data: model.SignedMarkerContent(false)},
		{Path: filepath.Join(v.MachinesDir, model.MarkerFileName), Data: model.MarkerContent(false)},
		{Path: old, Remove: true},
	}
	if err := Apply(Changes{Writes: ws}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) || !IsSigned(v) {
		t.Fatal("not applied")
	}
	if err := Apply(Changes{Writes: append(ws[:1:1], ws[0])}); err == nil {
		t.Fatal("duplicate path accepted")
	}
	// A failure restores everything.
	defer func() { rename = os.Rename }()
	n := 0
	rename = func(a, b string) error {
		if n++; n == 2 {
			return errors.New("boom")
		}
		return os.Rename(a, b)
	}
	ws2 := []SignedWrite{
		{Path: filepath.Join(root, "members", "genesis.json"), Data: []byte("g2")},
		{Path: filepath.Join(root, "policy.json"), Data: []byte("p2")},
	}
	if err := Apply(Changes{Writes: ws2}); err == nil {
		t.Fatal("expected failure")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "members", "genesis.json")); string(b) != "g" {
		t.Fatalf("not restored: %q", b)
	}
	if _, err := os.Stat(filepath.Join(root, "policy.json")); !os.IsNotExist(err) {
		t.Fatal("new file left")
	}
}

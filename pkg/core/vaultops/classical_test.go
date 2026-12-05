package vaultops

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

var ecKeyTypes = []string{"p256", "p384", "p521", "x25519"}

func setPolicy(t *testing.T, v Vault, scheme string) {
	t.Helper()
	if err := model.SavePolicy(filepath.Dir(v.MachinesDir), model.Policy{MinScheme: scheme}); err != nil {
		t.Fatal(err)
	}
}

// An EC/X25519 machine without a pq block joins and is granted in a v1 vault:
// classical-v1 wrap, marker written, opened with no PQ key at all.
func TestClassicalWrapEveryECScheme(t *testing.T) {
	for _, kt := range ecKeyTypes {
		t.Run(kt, func(t *testing.T) {
			v := newOrgVault(t, "proj")
			f := ecMachine(t, "c-"+kt, kt, false)
			if err := v.AddMachine(f.m); err != nil {
				t.Fatal(err)
			}
			mk := masterKey(t)
			granted, err := v.Grant("prod", f.m.ID, mk, "admin")
			if err != nil || !granted {
				t.Fatalf("grant: %v %v", granted, err)
			}
			if !exists(markerPath(v)) {
				t.Fatal("marker missing")
			}
			raw := readJSONMap(t, wrapPath(v, "prod", f.m.ID))
			if raw["version"] != float64(2) || raw["scheme"] != "classical-v1" || raw["pq"] != nil {
				t.Fatalf("wrap file %v", raw)
			}
			got, err := v.Unwrap("prod", f.m.ID, f.ck, nil)
			if err != nil || !bytes.Equal(got, mk) {
				t.Fatalf("unwrap without pq: %v", err)
			}
			// a caller with a pq key is a pq machine: in this marker vault
			// its classical wrap is refused (item 25 B); upgrade still reads it
			other := ecMachine(t, "o", kt, true)
			if _, err := v.Unwrap("prod", f.m.ID, f.ck, other.pq); !errors.Is(err, ErrNonHybridWrap) {
				t.Fatalf("unwrap with a pq key: %v", err)
			}
			if got, err := v.UnwrapForUpgrade("prod", f.m.ID, f.ck, other.pq); err != nil || !bytes.Equal(got, mk) {
				t.Fatalf("UnwrapForUpgrade with a pq key: %v", err)
			}
			// wrong key, other project, other machine id
			if _, err := v.Unwrap("prod", f.m.ID, ecMachine(t, "w", kt, false).ck, nil); err == nil {
				t.Fatal("wrong key accepted")
			}
			op := v
			op.Project = "other"
			if _, err := op.Unwrap("prod", f.m.ID, f.ck, nil); err == nil {
				t.Fatal("other project accepted")
			}
			b := mustRead(t, wrapPath(v, "prod", f.m.ID))
			os.WriteFile(wrapPath(v, "prod", "renamed"), b, 0o644)
			if _, err := v.Unwrap("prod", "renamed", f.ck, nil); err == nil {
				t.Fatal("other machine id accepted")
			}
			sch, err := v.WrapSchemes("prod")
			if err != nil || sch[f.m.ID] != WrapSchemeClassical {
				t.Fatalf("WrapSchemes %v %v", sch, err)
			}
			if vers, _ := v.WrapVersions("prod"); vers[f.m.ID] != 2 {
				t.Fatalf("WrapVersions %v", vers)
			}
		})
	}
}

func TestClassicalPolicyMatrix(t *testing.T) {
	for _, pol := range []string{"v1", "hybrid"} {
		v := newOrgVault(t, "proj")
		setPolicy(t, v, pol)
		for _, kt := range ecKeyTypes {
			f := ecMachine(t, "c-"+kt, kt, false)
			err := v.CheckWrappable(f.m)
			if pol == "v1" && err != nil {
				t.Fatalf("v1/%s: %v", kt, err)
			}
			if pol == "hybrid" {
				if err == nil || !strings.Contains(err.Error(), "vault policy: hybrid") {
					t.Fatalf("hybrid/%s: %v", kt, err)
				}
				if err := v.WrapFor(f.m, "prod", masterKey(t), "x"); err == nil || exists(wrapPath(v, "prod", f.m.ID)) {
					t.Fatalf("hybrid/%s: wrap written", kt)
				}
			}
			// with a pq block every policy gets a hybrid wrap
			h := ecMachine(t, "h-"+kt, kt, true)
			if err := v.WrapFor(h.m, "prod", masterKey(t), "x"); err != nil {
				t.Fatalf("%s/%s hybrid: %v", pol, kt, err)
			}
			if readJSONMap(t, wrapPath(v, "prod", h.m.ID))["scheme"] != "hybrid-v1" {
				t.Fatalf("%s/%s: pq machine not hybrid", pol, kt)
			}
		}
	}
}

// Under policy hybrid an existing classical wrap is refused by Unwrap (item
// 25 B; it was readable before), stays readable for machine upgrade, and
// Audit reports it.
func TestClassicalUnderHybridPolicyRefusedAndAudited(t *testing.T) {
	v := newOrgVault(t, "proj")
	f := ecMachine(t, "c1", "p384", false)
	saveMachine(t, v, f.m)
	mk := masterKey(t)
	if err := v.WrapFor(f.m, "prod", mk, "x"); err != nil {
		t.Fatal(err)
	}
	setPolicy(t, v, "hybrid")
	if _, err := v.Unwrap("prod", "c1", f.ck, nil); !errors.Is(err, ErrNonHybridWrap) ||
		!strings.Contains(err.Error(), "machine c1") || !strings.Contains(err.Error(), "pqvolt machine upgrade") {
		t.Fatalf("read under hybrid: %v", err)
	}
	if got, err := v.UnwrapForUpgrade("prod", "c1", f.ck, nil); err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("UnwrapForUpgrade under hybrid: %v", err)
	}
	if err := v.WrapFor(f.m, "dev", mk, "x"); err == nil {
		t.Fatal("classical write under hybrid accepted")
	}
	// machine upgraded later: still holds the classical wrap
	addPQ(t, f)
	saveMachine(t, v, f.m)
	fs, err := v.Audit()
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, x := range fs {
		kinds = append(kinds, x.Env+"/"+x.MachineID+"/"+string(x.Kind))
	}
	want := []string{"prod/c1/" + string(FindingClassicalWrapForPQMachine), "prod/c1/" + string(FindingClassicalWrapUnderHybridPolicy)}
	if !reflect.DeepEqual(kinds, want) {
		t.Fatalf("Audit = %v, want %v", kinds, want)
	}
	// the upgraded machine now gets hybrid wraps
	if err := v.WrapFor(f.m, "prod", mk, "x"); err != nil || readJSONMap(t, wrapPath(v, "prod", "c1"))["scheme"] != "hybrid-v1" {
		t.Fatalf("rewrap after upgrade: %v", err)
	}
}

// A machine that held a hybrid wrap never gets a classical-only one.
func TestClassicalNoDowngrade(t *testing.T) {
	for _, kt := range ecKeyTypes {
		v := newOrgVault(t, "proj")
		f := ecMachine(t, "m", kt, true)
		saveMachine(t, v, f.m)
		mk := masterKey(t)
		if err := v.WrapFor(f.m, "prod", mk, "m"); err != nil {
			t.Fatal(err)
		}
		f.m.PQ = nil
		saveMachine(t, v, f.m)
		before := mustRead(t, wrapPath(v, "prod", "m"))
		for name, err := range map[string]error{
			"CheckWrappable": v.CheckWrappable(f.m),
			"WrapFor":        v.WrapFor(f.m, "dev", mk, "m"),
			"Rewrap":         v.RewrapExisting("prod", mk, "m"),
		} {
			if err == nil || !strings.Contains(err.Error(), "previously had a v2 wrap") {
				t.Fatalf("%s/%s: %v", kt, name, err)
			}
		}
		if !bytes.Equal(before, mustRead(t, wrapPath(v, "prod", "m"))) || exists(wrapPath(v, "dev", "m")) {
			t.Fatalf("%s: downgrade changed the vault", kt)
		}
	}
}

// Rewrap and rotate keep a classical machine classical (and working).
func TestClassicalRewrapAndRotate(t *testing.T) {
	v := newOrgVault(t, "app")
	admin := rsaMachine(t, "admin", true)
	c := ecMachine(t, "tpm-ec", "p256", false)
	saveMachine(t, v, admin.m)
	saveMachine(t, v, c.m)
	oldKey := masterKey(t)
	if err := v.WrapAll([]*types.MachineInfo{admin.m, c.m}, "prod", oldKey, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := v.RewrapExisting("prod", oldKey, "admin"); err != nil {
		t.Fatal(err)
	}
	newKey := masterKey(t)
	os.MkdirAll(filepath.Join(v.SecretsDir, "prod"), 0o755)
	os.WriteFile(filepath.Join(v.SecretsDir, "prod", "A.enc.json"), sealSecret(t, oldKey, "1"), 0o644)
	if err := v.Rotate("prod", oldKey, newKey, "admin"); err != nil {
		t.Fatal(err)
	}
	if readJSONMap(t, wrapPath(v, "prod", "tpm-ec"))["scheme"] != "classical-v1" {
		t.Fatal("rotate changed the classical machine's scheme")
	}
	if got, err := v.Unwrap("prod", "tpm-ec", c.ck, nil); err != nil || !bytes.Equal(got, newKey) {
		t.Fatalf("classical after rotate: %v", err)
	}
}

// Swapping the scheme label between hybrid and classical files fails with a
// clear message at parse time.
func TestClassicalHybridFileCrossing(t *testing.T) {
	v := newOrgVault(t, "proj")
	h := ecMachine(t, "h", "p256", true)
	c := ecMachine(t, "c", "p256", false)
	for _, f := range []*fixture{h, c} {
		saveMachine(t, v, f.m)
		if err := v.WrapFor(f.m, "prod", masterKey(t), "x"); err != nil {
			t.Fatal(err)
		}
	}
	relabel := func(id, from, to string) {
		p := wrapPath(v, "prod", id)
		b := mustRead(t, p)
		os.WriteFile(p, bytes.Replace(b, []byte(`"`+from+`"`), []byte(`"`+to+`"`), 1), 0o644)
	}
	relabel("h", "hybrid-v1", "classical-v1")
	if _, err := v.Unwrap("prod", "h", h.ck, h.pq); err == nil || !strings.Contains(err.Error(), "must not have a pq part") {
		t.Fatalf("hybrid file as classical: %v", err)
	}
	relabel("c", "classical-v1", "hybrid-v1")
	if _, err := v.Unwrap("prod", "c", c.ck, h.pq); err == nil || !strings.Contains(err.Error(), "pq.alg") {
		t.Fatalf("classical file as hybrid: %v", err)
	}
	// a classical wrap with an RSA alg is refused at parse time
	var w model.WrappedKeyV2
	json.Unmarshal(mustRead(t, wrapPath(v, "prod", "c")), &w)
	w.Scheme, w.Classical.Alg, w.PQ = model.SchemeClassical, model.AlgRSAOAEP, model.AlgCT{}
	b, _ := json.Marshal(&w)
	if _, _, err := model.ParseWrapped(b); err == nil || !strings.Contains(err.Error(), "v1 wrap") {
		t.Fatalf("rsa classical: %v", err)
	}
}

// RSA machines without pq are unaffected: still the upstream v1 format.
func TestRSANoPQStillV1(t *testing.T) {
	v := newOrgVault(t, "proj")
	f := rsaMachine(t, "r", false)
	saveMachine(t, v, f.m)
	if err := v.WrapFor(f.m, "prod", masterKey(t), "r"); err != nil {
		t.Fatal(err)
	}
	if raw := readJSONMap(t, wrapPath(v, "prod", "r")); raw["version"] != nil || raw["scheme"] != nil {
		t.Fatalf("rsa without pq not v1: %v", raw)
	}
	if exists(markerPath(v)) {
		t.Fatal("v1 RSA wrap wrote the marker")
	}
}

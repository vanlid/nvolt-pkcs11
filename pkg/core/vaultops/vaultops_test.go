package vaultops

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iluxav/nvolt/pkg/core/hybrid"
	"github.com/iluxav/nvolt/pkg/core/model"
	"github.com/iluxav/nvolt/pkg/types"
)

// newOrgVault builds an org-style vault: machines/ at the root, wrapped_keys/
// and secrets/ under the project dir.
func newOrgVault(t *testing.T, project string) Vault {
	t.Helper()
	root := t.TempDir()
	v := Vault{
		MachinesDir:    filepath.Join(root, "machines"),
		WrappedKeysDir: filepath.Join(root, project, "wrapped_keys"),
		SecretsDir:     filepath.Join(root, project, "secrets"),
		Project:        project,
	}
	if err := os.MkdirAll(v.MachinesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	return v
}

type fixture struct {
	m  *types.MachineInfo
	ck hybrid.ClassicalKey
	pq hybrid.PQKey
	rk *rsa.PrivateKey // nil for p256
}

func pemOf(t *testing.T, der []byte) string {
	t.Helper()
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func addPQ(t *testing.T, f *fixture) {
	t.Helper()
	seed, err := hybrid.GenerateMLKEMSeed()
	if err != nil {
		t.Fatal(err)
	}
	pq, ek, err := hybrid.NewMLKEMKeyFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	f.pq = pq
	f.m.PQ = &types.PQInfo{Alg: model.AlgMLKEM, PublicKey: base64.StdEncoding.EncodeToString(ek), Fingerprint: hybrid.Fingerprint(ek), Sealer: "software"}
}

func rsaMachine(t *testing.T, id string, withPQ bool) *fixture {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		m: &types.MachineInfo{ID: id, PublicKey: pemOf(t, der), Fingerprint: hybrid.Fingerprint(der), Hostname: "h-" + id,
			CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)},
		ck: hybrid.NewSoftwareRSAKey(priv),
		rk: priv,
	}
	if withPQ {
		addPQ(t, f)
	}
	return f
}

func p256Machine(t *testing.T, id string, withPQ bool) *fixture {
	t.Helper()
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(priv.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		m:  &types.MachineInfo{ID: id, PublicKey: pemOf(t, der), Fingerprint: hybrid.Fingerprint(der), Hostname: "h-" + id, KeyType: "p256"},
		ck: hybrid.NewSoftwareP256Key(priv),
	}
	if withPQ {
		addPQ(t, f)
	}
	return f
}

func saveMachine(t *testing.T, v Vault, m *types.MachineInfo) {
	t.Helper()
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(v.MachinesDir, m.ID+".json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func wrapPath(v Vault, env, id string) string {
	return filepath.Join(v.WrappedKeysDir, env, id+".json")
}

func readJSONMap(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func masterKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func markerPath(v Vault) string { return filepath.Join(v.MachinesDir, model.MarkerFileName) }

func TestWrapForV1Machine(t *testing.T) {
	v := newOrgVault(t, "proj")
	f := rsaMachine(t, "m1", false)
	saveMachine(t, v, f.m)
	mk := masterKey(t)

	if err := v.WrapFor(f.m, "prod", mk, "m1"); err != nil {
		t.Fatalf("WrapFor: %v", err)
	}
	raw := readJSONMap(t, wrapPath(v, "prod", "m1"))
	if _, ok := raw["version"]; ok {
		t.Fatalf("v1 wrap must not carry a version field: %v", raw)
	}
	var w types.WrappedKey
	b, _ := os.ReadFile(wrapPath(v, "prod", "m1"))
	if err := json.Unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	if w.MachineID != "m1" || w.PublicKeyFingerprint != f.m.Fingerprint || w.GrantedBy != "m1" {
		t.Fatalf("unexpected v1 metadata: %+v", w)
	}
	ct, err := base64.StdEncoding.DecodeString(w.WrappedKey)
	if err != nil {
		t.Fatal(err)
	}
	// Exactly what the old internal/crypto.UnwrapKey does: RSA-OAEP-SHA256, no label.
	got, err := rsa.DecryptOAEP(sha256.New(), nil, f.rk, ct, nil)
	if err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("old-style unwrap failed: %v", err)
	}
	got, err = v.Unwrap("prod", "m1", f.ck, nil)
	if err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("Unwrap v1: %v", err)
	}
	if _, err := os.Stat(markerPath(v)); !os.IsNotExist(err) {
		t.Fatalf("v1 write must not create the marker (stat err %v)", err)
	}
}

func TestWrapForPQMachineWritesV2AndMarker(t *testing.T) {
	v := newOrgVault(t, "proj")
	f := rsaMachine(t, "m1", true)
	saveMachine(t, v, f.m)
	if err := v.WrapFor(f.m, "prod", masterKey(t), "me"); err != nil {
		t.Fatalf("WrapFor: %v", err)
	}
	b, err := os.ReadFile(wrapPath(v, "prod", "m1"))
	if err != nil {
		t.Fatal(err)
	}
	v1, v2, err := model.ParseWrapped(b)
	if err != nil || v1 != nil || v2 == nil {
		t.Fatalf("want v2 wrap, got v1=%v v2=%v err=%v", v1, v2, err)
	}
	if v2.Version != 2 || v2.Scheme != model.SchemeV2 || v2.MachineID != "m1" ||
		v2.Classical.Alg != model.AlgRSAOAEP || v2.PQ.Alg != model.AlgMLKEM ||
		v2.Classical.PublicKeyFingerprint != f.m.Fingerprint || v2.PQ.PublicKeyFingerprint != f.m.PQ.Fingerprint ||
		v2.GrantedBy != "me" {
		t.Fatalf("unexpected v2 fields: %+v", v2)
	}
	mb, err := os.ReadFile(markerPath(v))
	if err != nil {
		t.Fatalf("marker not written: %v", err)
	}
	if !bytes.Equal(mb, model.MarkerContent(false)) {
		t.Fatalf("marker content = %q", mb)
	}
}

func TestWrapForPolicyHybridRefusesV1Machine(t *testing.T) {
	v := newOrgVault(t, "proj")
	if err := model.SavePolicy(filepath.Dir(v.MachinesDir), model.Policy{MinScheme: "hybrid"}); err != nil {
		t.Fatal(err)
	}
	f := rsaMachine(t, "old-box", false)
	saveMachine(t, v, f.m)
	mk := masterKey(t)

	check := func(name string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "old-box") || !strings.Contains(err.Error(), "pqvolt machine upgrade") {
			t.Fatalf("%s: want refusal naming machine and `pqvolt machine upgrade`, got %v", name, err)
		}
		if _, serr := os.Stat(wrapPath(v, "prod", "old-box")); !os.IsNotExist(serr) {
			t.Fatalf("%s: no wrap file may be written", name)
		}
	}
	check("WrapFor", v.WrapFor(f.m, "prod", mk, "old-box"))
	_, err := v.Grant("prod", "old-box", mk, "someone")
	check("Grant", err)
	check("RewrapExisting", v.RewrapExisting("prod", mk, "old-box"))

	// A PQ machine is still fine under policy hybrid.
	g := rsaMachine(t, "new-box", true)
	saveMachine(t, v, g.m)
	if err := v.WrapFor(g.m, "prod", mk, "new-box"); err != nil {
		t.Fatalf("hybrid machine under hybrid policy: %v", err)
	}
}

func TestWrapForP256WithoutPQRefusedUnderHybrid(t *testing.T) {
	v := newOrgVault(t, "proj")
	if err := model.SavePolicy(filepath.Dir(v.MachinesDir), model.Policy{MinScheme: "hybrid"}); err != nil {
		t.Fatal(err)
	}
	f := p256Machine(t, "ec", false)
	err := v.WrapFor(f.m, "prod", masterKey(t), "ec")
	if err == nil || !strings.Contains(err.Error(), "ec") || !strings.Contains(err.Error(), "pqvolt machine upgrade") {
		t.Fatalf("want refusal, got %v", err)
	}
}

func TestListMachinesSkipsMarker(t *testing.T) {
	v := newOrgVault(t, "proj")
	saveMachine(t, v, rsaMachine(t, "m1", false).m)
	if err := os.WriteFile(markerPath(v), model.MarkerContent(false), 0o644); err != nil {
		t.Fatal(err)
	}
	ms, err := v.ListMachines()
	if err != nil {
		t.Fatalf("ListMachines: %v", err)
	}
	if len(ms) != 1 || ms[0].ID != "m1" {
		t.Fatalf("want only m1, got %+v", ms)
	}
}

func TestListMachinesMissingDir(t *testing.T) {
	v := Vault{MachinesDir: filepath.Join(t.TempDir(), "nope")}
	ms, err := v.ListMachines()
	if err != nil || len(ms) != 0 {
		t.Fatalf("want empty list, got %v %v", ms, err)
	}
}

func TestListMachinesAcceptsP256(t *testing.T) {
	v := newOrgVault(t, "proj")
	saveMachine(t, v, rsaMachine(t, "r1", false).m)
	saveMachine(t, v, p256Machine(t, "e1", true).m)
	if err := os.WriteFile(markerPath(v), model.MarkerContent(false), 0o644); err != nil {
		t.Fatal(err)
	}
	ms, err := v.ListMachines()
	if err != nil {
		t.Fatalf("ListMachines: %v", err)
	}
	got := map[string]*types.MachineInfo{}
	for _, m := range ms {
		got[m.ID] = m
	}
	if len(ms) != 2 || got["r1"] == nil || got["e1"] == nil {
		t.Fatalf("want r1 and e1, got %+v", ms)
	}
	if got["e1"].KeyType != "p256" || got["e1"].PQ == nil {
		t.Fatalf("p256 machine fields lost: %+v", got["e1"])
	}
}

func TestUnwrapV2SoftwareKeys(t *testing.T) {
	for _, tc := range []struct {
		name string
		mk   func(*testing.T, string, bool) *fixture
	}{{"rsa", rsaMachine}, {"p256", p256Machine}} {
		t.Run(tc.name, func(t *testing.T) {
			v := newOrgVault(t, "proj")
			f := tc.mk(t, "m-"+tc.name, true)
			saveMachine(t, v, f.m)
			mk := masterKey(t)
			if err := v.WrapFor(f.m, "prod", mk, f.m.ID); err != nil {
				t.Fatalf("WrapFor: %v", err)
			}
			got, err := v.Unwrap("prod", f.m.ID, f.ck, f.pq)
			if err != nil || !bytes.Equal(got, mk) {
				t.Fatalf("Unwrap: %v", err)
			}
			if _, err := v.Unwrap("prod", f.m.ID, f.ck, nil); err == nil || !strings.Contains(err.Error(), "this machine has no PQ key loaded") {
				t.Fatalf("want missing-PQ error, got %v", err)
			}
			// Wrong PQ key fails.
			other := tc.mk(t, "other", true)
			if _, err := v.Unwrap("prod", f.m.ID, f.ck, other.pq); err == nil {
				t.Fatal("unwrap with wrong PQ key must fail")
			}
		})
	}
}

func TestUnwrapBindsProjectAndEnvironment(t *testing.T) {
	v := newOrgVault(t, "proj-a")
	f := rsaMachine(t, "m1", true)
	saveMachine(t, v, f.m)
	if err := v.WrapFor(f.m, "prod", masterKey(t), "m1"); err != nil {
		t.Fatal(err)
	}
	// Same files, different project name → context mismatch.
	w := v
	w.Project = "proj-b"
	if _, err := w.Unwrap("prod", "m1", f.ck, f.pq); err == nil {
		t.Fatal("unwrap under another project must fail")
	}
	// Copy the prod wrap into dev → environment mismatch.
	b, _ := os.ReadFile(wrapPath(v, "prod", "m1"))
	if err := os.MkdirAll(filepath.Join(v.WrappedKeysDir, "dev"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wrapPath(v, "dev", "m1"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Unwrap("dev", "m1", f.ck, f.pq); err == nil {
		t.Fatal("prod wrap copied to dev must not unwrap")
	}
}

func loadV2(t *testing.T, path string) *model.WrappedKeyV2 {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, w, err := model.ParseWrapped(b)
	if err != nil || w == nil {
		t.Fatalf("parse v2: %v", err)
	}
	return w
}

func saveV2(t *testing.T, path string, w *model.WrappedKeyV2) {
	t.Helper()
	b, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// Review Focus 5: swapping classical.ct or pq.ct between two wrap files of the
// same machine must make unwrap fail.
func TestUnwrapSwappedCTFails(t *testing.T) {
	for _, tc := range []struct {
		name string
		mk   func(*testing.T, string, bool) *fixture
	}{{"rsa", rsaMachine}, {"p256", p256Machine}} {
		t.Run(tc.name, func(t *testing.T) {
			v := newOrgVault(t, "proj")
			f := tc.mk(t, "m1", true)
			saveMachine(t, v, f.m)
			// Two wrap files of the same machine and environment with
			// different master keys (e.g. before and after a rotation): only
			// the swapped field differs from a valid file.
			if err := v.WrapFor(f.m, "prod", masterKey(t), "m1"); err != nil {
				t.Fatal(err)
			}
			a := loadV2(t, wrapPath(v, "prod", "m1"))
			if err := v.WrapFor(f.m, "prod", masterKey(t), "m1"); err != nil {
				t.Fatal(err)
			}
			b := loadV2(t, wrapPath(v, "prod", "m1"))

			for _, swap := range []struct {
				field string
				apply func(dst, src *model.WrappedKeyV2)
			}{
				{"classical.ct", func(d, s *model.WrappedKeyV2) { d.Classical.CT = s.Classical.CT }},
				{"pq.ct", func(d, s *model.WrappedKeyV2) { d.PQ.CT = s.PQ.CT }},
			} {
				w := *b
				swap.apply(&w, a)
				saveV2(t, wrapPath(v, "prod", "m1"), &w)
				if _, err := v.Unwrap("prod", "m1", f.ck, f.pq); err == nil {
					t.Fatalf("swapped %s must fail", swap.field)
				}
			}
			// Untouched b still unwraps (the test really exercised valid files).
			saveV2(t, wrapPath(v, "prod", "m1"), b)
			if _, err := v.Unwrap("prod", "m1", f.ck, f.pq); err != nil {
				t.Fatalf("control unwrap: %v", err)
			}
		})
	}
}

func TestUnwrapRejectsEmptyV2Fields(t *testing.T) {
	v := newOrgVault(t, "proj")
	f := rsaMachine(t, "m1", true)
	saveMachine(t, v, f.m)
	if err := v.WrapFor(f.m, "prod", masterKey(t), "m1"); err != nil {
		t.Fatal(err)
	}
	orig := loadV2(t, wrapPath(v, "prod", "m1"))
	for _, tc := range []struct {
		field string
		clear func(*model.WrappedKeyV2)
	}{
		{"classical.ct", func(w *model.WrappedKeyV2) { w.Classical.CT = "" }},
		{"pq.ct", func(w *model.WrappedKeyV2) { w.PQ.CT = "" }},
		{"nonce", func(w *model.WrappedKeyV2) { w.Nonce = "" }},
		{"wrapped_key", func(w *model.WrappedKeyV2) { w.WrappedKey = "" }},
	} {
		w := *orig
		tc.clear(&w)
		saveV2(t, wrapPath(v, "prod", "m1"), &w)
		_, err := v.Unwrap("prod", "m1", f.ck, f.pq)
		if err == nil || !strings.Contains(err.Error(), tc.field) {
			t.Fatalf("empty %s: want error naming the field, got %v", tc.field, err)
		}
	}
}

func TestUnwrapMissingFile(t *testing.T) {
	v := newOrgVault(t, "proj")
	f := rsaMachine(t, "m1", false)
	_, err := v.Unwrap("prod", "m1", f.ck, nil)
	if err == nil || !os.IsNotExist(unwrapAll(err)) {
		t.Fatalf("want not-exist error, got %v", err)
	}
}

func unwrapAll(err error) error {
	for {
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return err
		}
		err = u.Unwrap()
	}
}

func TestRewrapExistingOnlyExisting(t *testing.T) {
	v := newOrgVault(t, "proj")
	has := rsaMachine(t, "has", false)
	not := rsaMachine(t, "not", false)
	self := rsaMachine(t, "self", true)
	for _, f := range []*fixture{has, not, self} {
		saveMachine(t, v, f.m)
	}
	old := masterKey(t)
	if err := v.WrapFor(has.m, "prod", old, "x"); err != nil {
		t.Fatal(err)
	}
	mk := masterKey(t)
	if err := v.RewrapExisting("prod", mk, "self"); err != nil {
		t.Fatalf("RewrapExisting: %v", err)
	}
	if _, err := os.Stat(wrapPath(v, "prod", "not")); !os.IsNotExist(err) {
		t.Fatal("machine without access must not be granted")
	}
	for _, f := range []*fixture{has, self} {
		got, err := v.Unwrap("prod", f.m.ID, f.ck, f.pq)
		if err != nil || !bytes.Equal(got, mk) {
			t.Fatalf("%s: want new master key, err %v", f.m.ID, err)
		}
	}
}

func TestRewrapExistingNoMachines(t *testing.T) {
	v := newOrgVault(t, "proj")
	if err := v.RewrapExisting("prod", masterKey(t), "self"); err == nil {
		t.Fatal("want error for empty vault")
	}
}

func TestGrant(t *testing.T) {
	v := newOrgVault(t, "proj")
	f := p256Machine(t, "e1", true)
	saveMachine(t, v, f.m)
	mk := masterKey(t)
	granted, err := v.Grant("prod", "e1", mk, "admin")
	if err != nil || !granted {
		t.Fatalf("first grant: %v %v", granted, err)
	}
	granted, err = v.Grant("prod", "e1", masterKey(t), "admin")
	if err != nil || granted {
		t.Fatalf("second grant must be a no-op: %v %v", granted, err)
	}
	if got, err := v.Unwrap("prod", "e1", f.ck, f.pq); err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("existing wrap must be kept: %v", err)
	}
	if _, err := v.Grant("prod", "ghost", mk, "admin"); err == nil || !strings.Contains(err.Error(), "ghost") {
		t.Fatalf("unknown machine: %v", err)
	}
}

func TestProjectVaultHasEmptyProjectContext(t *testing.T) {
	// Project (.nvolt) vaults: everything under one dir, Project "".
	root := filepath.Join(t.TempDir(), ".nvolt")
	v := Vault{MachinesDir: filepath.Join(root, "machines"), WrappedKeysDir: filepath.Join(root, "wrapped_keys"), SecretsDir: filepath.Join(root, "secrets")}
	if err := os.MkdirAll(v.MachinesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	f := rsaMachine(t, "m1", true)
	saveMachine(t, v, f.m)
	mk := masterKey(t)
	if err := v.WrapFor(f.m, "default", mk, "m1"); err != nil {
		t.Fatal(err)
	}
	if got, err := v.Unwrap("default", "m1", f.ck, f.pq); err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("unwrap: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "machines", model.MarkerFileName)); err != nil {
		t.Fatalf("marker must be in .nvolt/machines: %v", err)
	}
}

// A machine refused during a multi-machine rewrap (e.g. key rotation) must
// leave the vault untouched: no partial set of new wraps, no marker.
func TestRewrapExistingRefusalWritesNothing(t *testing.T) {
	for _, refusedID := range []string{"a-old", "z-old"} { // sorts before / after the writable machine
		t.Run(refusedID, func(t *testing.T) {
			v := newOrgVault(t, "proj")
			old := rsaMachine(t, refusedID, false)
			self := rsaMachine(t, "m-self", true)
			saveMachine(t, v, old.m)
			saveMachine(t, v, self.m)
			if err := v.WrapFor(old.m, "prod", masterKey(t), "x"); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(wrapPath(v, "prod", refusedID))
			if err := model.SavePolicy(filepath.Dir(v.MachinesDir), model.Policy{MinScheme: "hybrid"}); err != nil {
				t.Fatal(err)
			}
			err := v.RewrapExisting("prod", masterKey(t), "m-self")
			if err == nil || !strings.Contains(err.Error(), refusedID) {
				t.Fatalf("want refusal naming %s, got %v", refusedID, err)
			}
			if after, _ := os.ReadFile(wrapPath(v, "prod", refusedID)); !bytes.Equal(before, after) {
				t.Fatal("refused machine's wrap changed")
			}
			if _, err := os.Stat(wrapPath(v, "prod", "m-self")); !os.IsNotExist(err) {
				t.Fatal("no wrap may be written when any target is refused")
			}
			if _, err := os.Stat(markerPath(v)); !os.IsNotExist(err) {
				t.Fatal("marker must not be written when any target is refused")
			}
		})
	}
}

func TestCheckWrappable(t *testing.T) {
	v := newOrgVault(t, "proj")
	ok := []*fixture{rsaMachine(t, "r", false), rsaMachine(t, "rp", true), p256Machine(t, "ep", true)}
	for _, f := range ok {
		if err := v.CheckWrappable(f.m); err != nil {
			t.Fatalf("%s: %v", f.m.ID, err)
		}
	}
	badPEM := rsaMachine(t, "bad-pem", true)
	badPEM.m.PublicKey = "nope"
	badPQ := rsaMachine(t, "bad-pq", true)
	badPQ.m.PQ.PublicKey = base64.StdEncoding.EncodeToString([]byte("short"))
	badAlg := rsaMachine(t, "bad-alg", true)
	badAlg.m.PQ.Alg = "kyber"
	mismatch := p256Machine(t, "mismatch", true)
	mismatch.m.KeyType = "rsa"
	for _, f := range []*fixture{badPEM, badPQ, badAlg, mismatch} {
		err := v.CheckWrappable(f.m)
		if err == nil || !strings.Contains(err.Error(), f.m.ID) {
			t.Fatalf("%s: want refusal naming the machine, got %v", f.m.ID, err)
		}
		if err := v.WrapFor(f.m, "prod", masterKey(t), "x"); err == nil {
			t.Fatalf("%s: WrapFor must refuse too", f.m.ID)
		}
	}
	if _, err := os.Stat(markerPath(v)); !os.IsNotExist(err) {
		t.Fatal("refused wraps must not write the marker")
	}
}

// rc2 item 24 C / review 5: a hybrid wrap made for a pq key the machine's
// listed key REPLACED (pq.replaces) is replaced by a grant instead of
// "already has access"; a wrap for any other key is refused, not overwritten.
func TestGrantReplacesStaleHybridWrap(t *testing.T) {
	v := newOrgVault(t, "proj")
	oldF := p256Machine(t, "e1", true)
	saveMachine(t, v, oldF.m)
	if _, err := v.Grant("prod", "e1", masterKey(t), "admin"); err != nil {
		t.Fatal(err)
	}
	newF := p256Machine(t, "e1", true) // same id, rotated pq key
	if newF.m.PQ == nil || newF.m.PQ.Fingerprint == oldF.m.PQ.Fingerprint {
		t.Skip("fixture without a distinct pq key")
	}
	newF.m.PublicKey, newF.m.Fingerprint = oldF.m.PublicKey, oldF.m.Fingerprint
	newF.ck = oldF.ck
	saveMachine(t, v, newF.m)
	if _, err := v.Unwrap("prod", "e1", newF.ck, newF.pq); err == nil {
		t.Fatal("the stale wrap opened with the new pq key")
	}
	// Not a key the listed one replaced: refused, the wrap stays.
	before, _ := os.ReadFile(v.wrapPath("prod", "e1"))
	if granted, err := v.Grant("prod", "e1", masterKey(t), "admin"); err == nil || granted ||
		!strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("grant over a wrap for an unrelated key: %v %v", granted, err)
	}
	if after, _ := os.ReadFile(v.wrapPath("prod", "e1")); !bytes.Equal(before, after) {
		t.Fatal("the refused grant changed the wrap")
	}
	newF.m.PQ.Replaces = []string{oldF.m.PQ.Fingerprint}
	saveMachine(t, v, newF.m)
	mk := masterKey(t)
	granted, err := v.Grant("prod", "e1", mk, "admin")
	if err != nil || !granted {
		t.Fatalf("grant over a stale wrap: %v %v", granted, err)
	}
	if got, err := v.Unwrap("prod", "e1", newF.ck, newF.pq); err != nil || !bytes.Equal(got, mk) {
		t.Fatalf("after the re-grant: %v", err)
	}
	if granted, _ := v.Grant("prod", "e1", masterKey(t), "admin"); granted {
		t.Fatal("a current wrap must stay a no-op")
	}
}
